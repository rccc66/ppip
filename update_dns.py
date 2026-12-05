import os
os.environ["ORT_LOG_LEVEL"] = "ERROR"

import re, time, json, logging, subprocess, requests, urllib3
import concurrent.futures
from collections import Counter
from ipaddress import IPv4Address

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
logging.basicConfig(level=logging.INFO, format='%(asctime)s %(message)s')
log = logging.getLogger(__name__)

# ---------- 环境变量 ----------
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")
CF_API_TOKEN = os.getenv("CLOUDFLARE_API_TOKEN")
CF_ZONE_ID = os.getenv("CLOUDFLARE_ZONE_ID")
CF_DNS_NAME = (os.getenv("CLOUDFLARE_DNS_NAME") or "").strip() or "us"
CF_DOMAIN = os.getenv("CLOUDFLARE_DOMAIN")
# 纯净度阈值：只保留评分 == 0 的 IP
ABUSE_THRESHOLD = 0

# PPIP 数据源
PPIP_RESOLVE_URL = "https://ppip.ishtq.de5.net/resolve"
PPIP_CHECK_URL = "https://api.090227.xyz/check"
PPIP_SOURCE_DOMAIN = os.getenv("PPIP_SOURCE_DOMAIN", "ProxyIP.US.CMLiussss.net")
PPIP_CHECK_LIMIT = int((os.getenv("PPIP_CHECK_LIMIT") or "").strip() or "30")
PPIP_CONCURRENCY = int((os.getenv("PPIP_CONCURRENCY") or "").strip() or "10")
# 单次请求超时（秒）—— 30s 太长，200 个 IP / 5 并发 = 1200s 会超 workflow timeout
PPIP_CHECK_TIMEOUT = int((os.getenv("PPIP_CHECK_TIMEOUT") or "").strip() or "15")
# 失败重试次数（避免瞬时网络抖动误删）
PPIP_CHECK_RETRIES = int((os.getenv("PPIP_CHECK_RETRIES") or "").strip() or "1")
# 延迟阈值（毫秒）：复检时延迟超过此值的 IP 也删除，0 表示不启用
# 默认 50，可用 PPIP_MAX_LATENCY_MS 覆盖；设为 0 关闭延迟清理
PPIP_MAX_LATENCY_MS = int((os.getenv("PPIP_MAX_LATENCY_MS") or "").strip() or "50")

CFST_BINARY = os.getenv("CFST_BINARY", "./cfst")

ABUSE_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
CF_DNS_RECORDS_URL = f"https://api.cloudflare.com/client/v4/zones/{CF_ZONE_ID}/dns_records"
# 与工作流约定：只有 DNS 写入前的暂时性问题才请求整轮重试。
RETRY_EXIT_CODE = 75


# ---------- Cloudflare 配置校验 ----------
def _verify_cf_config():
    """启动时校验 Cloudflare 配置，避免做了一堆工作最后 DNS 加不上"""
    fqdn = f"{CF_DNS_NAME}.{CF_DOMAIN}"
    log.info("===== Cloudflare 配置检查 =====")
    log.info(f"  CLOUDFLARE_ZONE_ID: {CF_ZONE_ID}")
    log.info(f"  CLOUDFLARE_DOMAIN: {CF_DOMAIN!r}")
    log.info(f"  CLOUDFLARE_DNS_NAME: {CF_DNS_NAME!r}")
    log.info(f"  拼接的 FQDN: {fqdn!r}")

    if not CF_DOMAIN or "." not in CF_DOMAIN:
        log.error(f"❌ CLOUDFLARE_DOMAIN 不像根域名: {CF_DOMAIN!r}")
        return False
    if not CF_DNS_NAME or not re.match(r'^[a-zA-Z0-9-]+$', CF_DNS_NAME):
        log.error(f"❌ CLOUDFLARE_DNS_NAME 含非法字符: {CF_DNS_NAME!r}")
        return False

    try:
        r = requests.get(f"https://api.cloudflare.com/client/v4/zones/{CF_ZONE_ID}",
                         headers={"Authorization": f"Bearer {CF_API_TOKEN}"}, timeout=15)
        if r.status_code == 200:
            zone = r.json().get("result", {})
            zone_name = zone.get("name", "")
            log.info(f"  ✅ Zone: name={zone_name!r}, status={zone.get('status')}")
            if zone_name and zone_name != CF_DOMAIN:
                log.error(f"❌ Zone 实际 name 是 {zone_name!r}，但 CLOUDFLARE_DOMAIN 是 {CF_DOMAIN!r}")
                return False
        elif r.status_code == 403:
            log.error(f"❌ Token 无权限访问 zone（403）")
            return False
        elif r.status_code == 404:
            log.error(f"❌ Zone 不存在（404），CLOUDFLARE_ZONE_ID 错了")
            return False
        else:
            log.error(f"❌ Zone 验证失败 HTTP {r.status_code}")
            return False
    except Exception as e:
        log.error(f"❌ Zone 验证异常: {e}")
        return False
    return True


# ---------- 第一步：从 PPIP 拉取候选 IP ----------
def fetch_ips_from_ppip():
    log.info(f"===== 第一步：从 PPIP 拉取候选 IP =====")
    log.info(f"源域名: {PPIP_SOURCE_DOMAIN}")
    try:
        r = requests.get(PPIP_RESOLVE_URL,
                         params={"proxyip": PPIP_SOURCE_DOMAIN}, timeout=30)
        r.raise_for_status()
        targets = r.json()
    except Exception as e:
        log.error(f"❌ PPIP resolve 失败: {e}")
        return []

    if not isinstance(targets, list):
        log.error(f"❌ PPIP 返回格式异常: {type(targets)}")
        return []

    log.info(f"✅ PPIP 返回 {len(targets)} 个候选目标")
    targets = targets[:PPIP_CHECK_LIMIT]
    log.info(f"限制检测前 {PPIP_CHECK_LIMIT} 个")
    return targets


# ---------- 第二步：批量验证 IP ----------
def _is_ipv4(value):
    if not isinstance(value, str):
        return False
    try:
        IPv4Address(value)
    except ValueError:
        return False
    return True


def _probe_error_summary(probe):
    code = probe.get("status_code")
    if type(code) is int and 100 <= code <= 599:
        if code == 200:
            return "IPv4 探针 HTTP 200 但未返回有效结果"
        return f"IPv4 探针 HTTP {code}"
    # 只展示类别，不输出远端响应正文、证书名或原始错误文本。
    error = probe.get("error")
    if isinstance(error, str):
        message = error.lower()
        for marker, summary in (
            ("tcp connect", "IPv4 探针 TCP 连接失败"),
            ("tls", "IPv4 探针 TLS 失败"),
            ("证书", "IPv4 探针证书校验失败"),
            ("timeout", "IPv4 探针超时"),
        ):
            if marker in message:
                return summary
    return "IPv4 探针未通过"


def _parse_ppip_result(target, ip, data):
    if not isinstance(data, dict) or type(data.get("success")) is not bool:
        return "unknown", "接口结果缺少 success", None
    if "candidate" in data and data["candidate"] != target:
        return "unknown", "接口返回的目标不一致", None

    supports_ipv4 = data.get("supports_ipv4")
    if "supports_ipv4" in data and type(supports_ipv4) is not bool:
        return "unknown", "接口的 supports_ipv4 格式异常", None

    probes = data.get("probe_results")
    if not isinstance(probes, dict):
        return "unknown", "接口结果缺少探针信息", None
    ipv4 = probes.get("ipv4")
    if ipv4 is None and data["success"] and supports_ipv4 is False:
        ipv6 = probes.get("ipv6")
        if isinstance(ipv6, dict) and ipv6.get("ok") is True:
            return "invalid", "仅 IPv6 通过", None
    if not isinstance(ipv4, dict) or type(ipv4.get("ok")) is not bool:
        return "unknown", "IPv4 探针结果缺失或格式异常", None
    if not ipv4["ok"]:
        if supports_ipv4 is True:
            return "unknown", "接口的 IPv4 判定不一致", None
        return "invalid", _probe_error_summary(ipv4), None
    if not data["success"] or supports_ipv4 is False:
        return "unknown", "接口的 IPv4 判定不一致", None

    exit_info = ipv4.get("exit")
    exit_ip = (exit_info.get("ip") or exit_info.get("ipAddress")) if isinstance(exit_info, dict) else None
    if not _is_ipv4(exit_ip):
        return "unknown", "接口未返回有效的 IPv4 出口", None
    latency = data.get("responseTime")
    if type(latency) not in (int, float) or not 0 <= latency < float("inf"):
        latency = None
    return "valid", None, {
        "target": target,
        "ip": ip,
        "exit_ip": exit_ip,
        "country": exit_info.get("country"),
        "asOrganization": exit_info.get("asOrganization"),
        "latency": latency,
        "colo": data.get("colo"),
    }


def _check_one_ip(target):
    """返回状态、日志摘要和通过详情；只重试暂时性的接口错误。"""
    if not isinstance(target, str):
        return "unknown", "候选格式异常", None
    ip, sep, port = target.partition(":")
    if not _is_ipv4(ip):
        return "unknown", "候选不是 IPv4 地址，未检测", None
    if sep and (not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535):
        return "unknown", "候选端口格式异常", None

    retries = max(0, PPIP_CHECK_RETRIES)
    for attempt in range(retries + 1):
        retryable = False
        try:
            r = requests.get(PPIP_CHECK_URL, params={"proxyip": target},
                             timeout=PPIP_CHECK_TIMEOUT, allow_redirects=False)
        except requests.exceptions.Timeout:
            reason = "接口请求超时"
            retryable = True
        except requests.exceptions.SSLError:
            reason = "接口 TLS 校验失败"
        except requests.exceptions.ProxyError:
            reason = "接口代理连接失败"
        except requests.exceptions.ConnectionError:
            reason = "接口连接失败"
            retryable = True
        except requests.exceptions.RequestException:
            reason = "接口请求异常"
        else:
            if r.status_code == 200:
                try:
                    data = r.json()
                except ValueError:
                    return "unknown", "接口 HTTP 200 但响应不是有效 JSON", None
                return _parse_ppip_result(target, ip, data)
            reason = f"接口 HTTP {r.status_code}"
            retryable = r.status_code in (408, 429) or 500 <= r.status_code <= 599

        if not retryable or attempt == retries:
            return ("temporary" if retryable else "unknown"), reason, None
        time.sleep(1)


def check_ips_via_ppip(targets, label="第二步"):
    """并发验证 IP，返回通过详情及每个目标的状态。"""
    log.info(f"===== {label}：批量验证 IP（并发 {PPIP_CONCURRENCY}） =====")
    valid_ips = []
    statuses = {}
    reasons = Counter()

    with concurrent.futures.ThreadPoolExecutor(max_workers=PPIP_CONCURRENCY) as ex:
        futures = {ex.submit(_check_one_ip, t): t for t in targets}
        for i, fut in enumerate(concurrent.futures.as_completed(futures), 1):
            status, reason, result = fut.result()
            target = futures[fut]
            if isinstance(target, str):
                statuses[target] = status
            if status == "valid":
                valid_ips.append(result)
                log.info(f"  [{i}/{len(targets)}] ✅ {result['ip']} "
                         f"({result['country']}, {result['asOrganization']}, "
                         f"{result['latency']}ms)")
            else:
                reasons[status, reason] += 1

    unverified = sum(count for (status, _), count in reasons.items() if status in {"unknown", "temporary"})
    invalid = sum(count for (status, _), count in reasons.items() if status == "invalid")
    log.info(f"有效 IP: {len(valid_ips)}，探针未通过: {invalid}，未能判定: {unverified}")
    for (_, reason), count in reasons.most_common(6):
        log.info(f"  {reason}：{count} 个")
    return valid_ips, statuses


# ---------- 第三步：AbuseIPDB 纯净度检测 ----------
def abuseipdb_check(ip):
    r = requests.get(ABUSE_CHECK_URL,
                     headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
                     params={"ipAddress": ip, "maxAgeInDays": 90},
                     timeout=15)
    r.raise_for_status()
    return r.json()["data"]["abuseConfidenceScore"]


def filter_clean_ips(valid_ips):
    """只保留 AbuseIPDB 评分 == 0 的 IP"""
    log.info(f"===== 第三步：AbuseIPDB 纯净度检测（只保留评分=0） =====")
    clean = []
    for idx, item in enumerate(valid_ips, 1):
        ip = item["ip"]
        try:
            score = abuseipdb_check(ip)
            status = "✅" if score == 0 else "❌"
            log.info(f"  [{idx}/{len(valid_ips)}] {status} {ip} 评分: {score}")
            if score == ABUSE_THRESHOLD:
                clean.append(item)
            time.sleep(0.5)
        except Exception as e:
            log.info(f"  [{idx}/{len(valid_ips)}] ❌ {ip} 失败: {e}")
    log.info(f"纯净 IP（评分=0）: {len(clean)} 个")
    return clean


# ---------- Cloudflare DNS 操作 ----------
# 缓存现有 DNS IP 集合，避免每次 create_dns_record 都拉全部记录
_DNS_IP_CACHE = None
_DNS_CACHE_TIME = 0
_DNS_CACHE_TTL = 60  # 缓存 60 秒


def get_dns_records():
    """读取指定名称的全部 A 记录；分页或记录异常时不使用不完整结果。"""
    fqdn = f"{CF_DNS_NAME}.{CF_DOMAIN}"
    headers = {"Authorization": f"Bearer {CF_API_TOKEN}",
               "Content-Type": "application/json"}
    all_records = []
    record_ids = set()
    page = 1
    per_page = 200
    expected_pages = None
    while True:
        r = requests.get(CF_DNS_RECORDS_URL, headers=headers,
                         params={"type": "A", "name": fqdn,
                                 "page": page, "per_page": per_page},
                         timeout=15)
        r.raise_for_status()
        data = r.json()
        if not isinstance(data, dict) or data.get("success") is not True:
            raise ValueError("Cloudflare 未确认 DNS 查询成功")
        records = data.get("result")
        info = data.get("result_info")
        if not isinstance(records, list) or not isinstance(info, dict):
            raise ValueError("Cloudflare DNS 分页数据异常")
        total_pages = info.get("total_pages")
        if (type(total_pages) is not int or total_pages < 0
                or info.get("page", page) != page
                or (expected_pages is not None and total_pages != expected_pages)
                or (not records and (page > 1 or total_pages > 1))
                or (records and page > total_pages)):
            raise ValueError("Cloudflare DNS 分页不完整或列表已变化")
        expected_pages = total_pages
        for record in records:
            if (not isinstance(record, dict) or record.get("type") != "A"
                    or not isinstance(record.get("name"), str)
                    or record["name"].rstrip(".").lower() != fqdn.rstrip(".").lower()
                    or not isinstance(record.get("id"), str) or not record["id"]
                    or record["id"] in record_ids or not _is_ipv4(record.get("content"))):
                raise ValueError("Cloudflare 返回不匹配或重复的 DNS 记录")
            record_ids.add(record["id"])
        all_records.extend(records)
        if page >= total_pages:
            return all_records
        page += 1


def _get_existing_dns_ips():
    """获取现有 DNS 记录的 IP 集合，带缓存避免每次添加都拉全表"""
    global _DNS_IP_CACHE, _DNS_CACHE_TIME
    now = time.time()
    if _DNS_IP_CACHE is not None and (now - _DNS_CACHE_TIME) < _DNS_CACHE_TTL:
        return _DNS_IP_CACHE
    records = get_dns_records()
    _DNS_IP_CACHE = {r["content"] for r in records if r.get("content")}
    _DNS_CACHE_TIME = now
    return _DNS_IP_CACHE


def _invalidate_dns_cache():
    """添加/删除后让缓存失效"""
    global _DNS_IP_CACHE
    _DNS_IP_CACHE = None


def create_dns_record(ip):
    existing = _get_existing_dns_ips()
    if ip in existing:
        log.info(f"IP {ip} 已存在")
        return
    fqdn = f"{CF_DNS_NAME}.{CF_DOMAIN}"
    payload = {"type": "A", "name": fqdn, "content": ip,
               "ttl": 1, "proxied": False}
    r = requests.post(CF_DNS_RECORDS_URL,
                      headers={"Authorization": f"Bearer {CF_API_TOKEN}",
                               "Content-Type": "application/json"},
                      json=payload, timeout=15)
    r.raise_for_status()
    data = r.json()
    record = data.get("result") if isinstance(data, dict) else None
    if (not isinstance(data, dict) or data.get("success") is not True
            or not isinstance(record, dict) or record.get("content") != ip):
        raise ValueError("Cloudflare 未确认添加该记录")
    log.info(f"已添加 DNS: {fqdn} -> {ip}")
    # 更新缓存
    existing.add(ip)


def delete_dns_record(rid, ip):
    r = requests.delete(f"{CF_DNS_RECORDS_URL}/{rid}",
                        headers={"Authorization": f"Bearer {CF_API_TOKEN}",
                                 "Content-Type": "application/json"},
                        timeout=15)
    r.raise_for_status()
    data = r.json()
    if (not isinstance(data, dict) or data.get("success") is not True
            or not isinstance(data.get("result"), dict) or data["result"].get("id") != rid):
        raise ValueError("Cloudflare 未确认删除该记录")
    _invalidate_dns_cache()
    log.info(f"已删除: {ip}")


def add_ips_to_dns(clean_ips):
    log.info(f"===== 第四步：添加 DNS 记录 =====")
    added = []
    for item in clean_ips:
        try:
            create_dns_record(item["ip"])
            added.append(item["ip"])
        except (requests.exceptions.RequestException, ValueError) as e:
            log.warning(f"DNS 添加未能确认：{type(e).__name__}")
        time.sleep(0.3)
    log.info(f"确认已存在或已添加 {len(added)}/{len(clean_ips)} 个 IP")
    return added


# ---------- 第五步：用 PPIP API 复检 IP ----------
def verify_proxyips_via_api():
    """返回复检时的记录、每个 IP 的状态和有效延迟。"""
    log.info("===== 第五步：用 PPIP API 复检 IP =====")
    records = get_dns_records()
    if not records:
        log.info("无 DNS 记录")
        return [], {}, {}

    all_ips = list(dict.fromkeys(r["content"] for r in records))
    log.info(f"复检 {len(all_ips)} 个 IP")
    targets = [f"{ip}:443" for ip in all_ips]
    valid_results, statuses = check_ips_via_ppip(targets, label="复检")
    ip_status = {ip: statuses.get(f"{ip}:443", "unknown") for ip in all_ips}
    latency_map = {r["ip"]: r["latency"] for r in valid_results if r["latency"] is not None}

    passed = sum(status == "valid" for status in ip_status.values())
    log.info(f"复检通过: {passed}/{len(all_ips)}")
    return records, ip_status, latency_map


# ---------- 第七步：CloudflareST 测速 ----------
def run_cloudflare_speedtest(valid_ips):
    if not valid_ips:
        log.info("无有效 IP，跳过测速")
        return []
    log.info(f"===== CloudflareST 测速 =====")
    with open("cf_ips.txt", "w") as f:
        for ip in valid_ips:
            f.write(ip + "\n")
    if not os.path.exists(CFST_BINARY):
        log.info(f"未找到 {CFST_BINARY}，跳过测速")
        return []
    cmd = [CFST_BINARY, "-f", "cf_ips.txt", "-o", "cf_speedtest.csv",
           "-n", "200", "-t", "4", "-dn", "10", "-dt", "10", "-tp", "443",
           "-tl", "300", "-sl", "0", "-p", "10", "-allip",
           "-url", "http://speed.cloudflare.com/__down?bytes=99999999"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
        for line in (r.stdout or "").splitlines():
            log.info(line)
        for line in (r.stderr or "").splitlines():
            log.info(f"[stderr] {line}")
    except Exception as e:
        log.info(f"测速失败: {e}")
        return []

    results = []
    if os.path.exists("cf_speedtest.csv"):
        try:
            with open("cf_speedtest.csv") as f:
                lines = f.readlines()
            for line in lines[1:]:
                p = [x.strip() for x in line.strip().split(",") if x.strip()]
                if len(p) >= 6:
                    try:
                        speed = float(p[5])
                    except Exception:
                        speed = 0.0
                    results.append({"ip": p[0], "speed_mbps": speed,
                                    "latency": p[4] if len(p) > 4 else "",
                                    "loss": p[3] if len(p) > 3 else "",
                                    "region": p[6] if len(p) > 6 else ""})
            if results:
                results.sort(key=lambda x: x["speed_mbps"], reverse=True)
                log.info("===== 速度排名 =====")
                for i, it in enumerate(results, 1):
                    log.info(f"  #{i} {it['ip']} -> {it['speed_mbps']:.2f} MB/s, "
                             f"延迟 {it['latency']}, 丢包 {it['loss']}, 区域 {it['region']}")
        except Exception as e:
            log.info(f"解析失败: {e}")
    return results


# ---------- 第六步：有保护的 DNS 清理 ----------
def _record_snapshot(records):
    return {(r["id"], r["name"], r["type"], r["content"]) for r in records}


def cleanup_failed_ips(records, ip_status, latency_map):
    """复检可信且有可保留的记录才清理；返回本轮状态。"""
    if not records:
        return "empty"
    passed = {ip for ip, status in ip_status.items() if status == "valid"}
    if not passed:
        log.warning("复检没有 IPv4 通过，已跳过清理，保留现有 DNS")
        return "skipped"
    if any(ip_status.get(r["content"]) not in {"valid", "invalid"} for r in records):
        log.warning("复检有无法判定的结果，已跳过清理，保留现有 DNS")
        return "skipped"

    # 探针失败只报告，不据此自动删除；上游探针失败不等于记录失效。
    failed_count = sum(status == "invalid" for status in ip_status.values())
    if failed_count:
        log.warning(f"{failed_count} 个 IP 探针未通过，只报告，不删除")

    high_latency = {ip for ip in passed if PPIP_MAX_LATENCY_MS > 0
                    and ip in latency_map and latency_map[ip] > PPIP_MAX_LATENCY_MS}
    if not high_latency:
        log.info("===== 无需清理 =====")
        return "done"

    # 必须留下至少一条本轮通过且不在删除名单里的同名 A 记录。
    if not any(r["content"] in passed - high_latency for r in records):
        log.warning("清理后将无本轮通过的 A 记录可保留，已跳过清理")
        return "skipped"
    if _record_snapshot(get_dns_records()) != _record_snapshot(records):
        log.warning("DNS 记录在复检期间发生变化，已跳过清理")
        return "skipped"

    log.info(f"===== 清理 {len(high_latency)} 个已通过但高延迟的 IP =====")
    deleted_count = 0
    for r in records:
        if r["content"] not in high_latency:
            continue
        try:
            delete_dns_record(r["id"], r["content"])
            deleted_count += 1
        except (requests.exceptions.RequestException, ValueError) as e:
            log.error(f"删除未能确认，已停止后续删除：{type(e).__name__}")
            log.info(f"本轮已确认删除 {deleted_count} 个 DNS 记录")
            return "skipped"
    log.info(f"已删除 {deleted_count} 个 DNS 记录")
    return "done"


# ---------- 主流程 ----------
def run_cleanup_only():
    """独立清理模式：只跑第五步复检 + 第六步清理，跳过 1-4 步。
    用法：python update_dns.py cleanup
    适合：之前 workflow 超时没清理干净的旧失败记录
    """
    import sys
    if not _verify_cf_config():
        log.error("❌ Cloudflare 配置校验失败")
        sys.exit(1)

    log.info("===== 独立清理模式 =====")
    try:
        records, ip_status, latency_map = verify_proxyips_via_api()
        outcome = cleanup_failed_ips(records, ip_status, latency_map)
    except (requests.exceptions.RequestException, ValueError) as e:
        log.error(f"独立清理未完成：{type(e).__name__}")
        sys.exit(2)
    if outcome == "skipped":
        sys.exit(2)
    log.info("===== 清理完毕 =====")


def main():
    import sys
    # 支持 `python update_dns.py cleanup` 子命令
    if len(sys.argv) > 1 and sys.argv[1] == "cleanup":
        return run_cleanup_only()

    if not _verify_cf_config():
        log.error("❌ Cloudflare 配置校验失败")
        sys.exit(1)

    targets = fetch_ips_from_ppip()
    if not targets:
        log.error("❌ 未获取到候选 IP")
        sys.exit(1)

    valid_ips, statuses = check_ips_via_ppip(targets, label="第二步")
    if not valid_ips:
        log.error("❌ 无候选 IP 通过 IPv4 验证，未修改 DNS；原因见上方汇总")
        if statuses and all(status == "temporary" for status in statuses.values()):
            sys.exit(RETRY_EXIT_CODE)
        sys.exit(1)

    clean_ips = filter_clean_ips(valid_ips)
    if not clean_ips:
        log.error("❌ 无纯净 IP（评分=0）")
        sys.exit(1)

    added_ips = add_ips_to_dns(clean_ips)
    if not added_ips:
        log.error("❌ 未能确认任何 DNS 添加结果，不自动重试写入")
        sys.exit(2)
    log.info(f"确认有 {len(added_ips)} 个目标已存在或已添加到 DNS")

    # DNS 已有可能发生变更；复检异常时不再补跑整批或自动重试写入。
    try:
        records, ip_status, latency_map = verify_proxyips_via_api()
        outcome = cleanup_failed_ips(records, ip_status, latency_map)
    except (requests.exceptions.RequestException, ValueError) as e:
        log.error(f"复检或清理未完成：{type(e).__name__}")
        sys.exit(2)

    if outcome == "skipped":
        sys.exit(2)
    if ip_status:
        # 只用本轮明确通过且符合延迟条件的 IP 测速。
        valid_after_check = [ip for ip, s in ip_status.items() if s == "valid"
                            and ip in latency_map and latency_map[ip] <= PPIP_MAX_LATENCY_MS]
        run_cloudflare_speedtest(valid_after_check)

    log.info("===== 全部完毕 =====")


if __name__ == "__main__":
    main()
