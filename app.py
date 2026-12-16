# -*- coding: utf-8 -*-
"""
SEU 素质讲座抢座助手 - 本地服务
流程: 浏览器登录(SSO) -> 提取Cookie -> 查询讲座列表 -> 定时调用 yySave.do 抢座
"""
import base64
import hashlib
import json
import re
import threading
import time
from datetime import datetime
from email.utils import parsedate_to_datetime
from pathlib import Path

import requests
from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

ROOT = Path(__file__).parent
COOKIE_FILE = ROOT / "session_cookies.json"
DEVICE_FILE = ROOT / "device_trust.json"
BROWSER_PROFILE_DIR = ROOT / ".browser_profile"
CONSOLE_URL = "http://127.0.0.1:8787"
BASE = "https://ehall.seu.edu.cn/gsapp/sys/jzxxtjapp"
APP_PAGE = BASE + "/*default/index.do"
AUTH = "https://auth.seu.edu.cn/auth/casback"
SERVICE = "http://ehall.seu.edu.cn/login?service=https://ehall.seu.edu.cn/new/index.html"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

# 全局会话(Cookie 鉴权, _WEU 自动滚动更新)
# 注意:会话默认头必须保持最小!requests 会把会话头合并进每个请求,
# 若默认带 X-Requested-With 等头,导航类 GET 也会被后端当成 AJAX 直接 401
session = requests.Session()
session.trust_env = False  # 绕过系统代理(Reqable 等抓包代理的 MITM 证书会导致 SSL 校验失败)
session.headers.update({"User-Agent": UA})
http_lock = threading.RLock()

# 讲座应用 API 请求头(在 api_post 里按次传入,不进会话默认头)
API_HEADERS = {
    "X-Requested-With": "XMLHttpRequest",
    "Accept": "application/json, text/javascript, */*; q=0.01",
    "Origin": "https://ehall.seu.edu.cn",
    "Referer": APP_PAGE,
    "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
}

state = {
    "login": "none",        # none | processing | logged_in | failed
    "login_msg": "",
    "login_gen": 0,         # 登录任务代次(用于取消/抢占上一次未完成的浏览器登录)
    "browser_waiting": False,
    "server_offset": 0.0,  # 服务器时间 - 本地时间(秒)
    "time_synced": False,  # 是否已根据服务器响应 Date 头完成校准
    "precision_synced": False,  # 是否已完成多样本跨秒边界高精度校准
    "login_trace": [],     # 登录/会话链路每一步的详细追踪
}


def server_now() -> float:
    """返回当前校准后的学校服务器时间戳(epoch 秒)"""
    return time.time() + state["server_offset"]


def _sync_offset_from_resp(r, t_req: float | None = None):
    """每次收到学校服务器响应时,从 HTTP Date 头提取时间偏移;
    由于单次 Date 头只有整秒精度(截断小数秒,期望偏差 +0.5s),
    若已完成多样本高精度校准且偏差在合理范围内,则不被单次粗采样覆盖。
    """
    d = r.headers.get("Date")
    if not d:
        return
    try:
        t_resp = time.time()
        local_ref = (t_req + t_resp) / 2.0 if t_req else t_resp
        # Date 头是整秒下取整(floor),单次无偏估计补 +0.5s
        single_offset = parsedate_to_datetime(d).timestamp() - local_ref + 0.5
        if not state.get("precision_synced") or abs(single_offset - state["server_offset"]) > 1.2:
            state["server_offset"] = single_offset
        state["time_synced"] = True
    except Exception:
        pass


def _trace(msg):
    state["login_trace"].append(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}")
    del state["login_trace"][:-80]


def _is_persistent_gateway_cookie(name: str, domain: str) -> bool:
    """判断是否为需要跨次登录持久保留的设备信任或零信任网关(SDP/vpn)通行 Cookie"""
    if name.startswith("TRUST_DEVICE_"):
        return True
    if name.startswith("sdp_app_session"):
        return True
    if "vpn.seu.edu.cn" in domain and name in (
        "sid", "sid.sig", "sid-legacy", "sid-legacy.sig",
        "straceid", "straceid.sig", "sdp_limit_auth_tag", "sdp_limit_auth_tag.sig", "online",
    ):
        return True
    return False


def _harvest_trust_cookies(cookies_iter):
    """从 Cookie 列表中提取 auth.seu.edu.cn 的 TRUST_DEVICE_<fingerPrint> 及零信任网关 sdp_app_session 凭证并持久化"""
    trust_list = []
    fp = None
    for c in cookies_iter:
        name = c["name"] if isinstance(c, dict) else getattr(c, "name", "")
        val = c["value"] if isinstance(c, dict) else getattr(c, "value", "")
        dom = (c.get("domain") if isinstance(c, dict) else getattr(c, "domain", "")) or "auth.seu.edu.cn"
        path = (c.get("path") if isinstance(c, dict) else getattr(c, "path", "")) or "/"
        dom_clean = dom.lstrip(".")
        if _is_persistent_gateway_cookie(name, dom_clean) and val:
            if name.startswith("TRUST_DEVICE_"):
                suffix = name[len("TRUST_DEVICE_"):]
                if suffix:
                    fp = suffix
            trust_list.append({
                "name": name,
                "value": val,
                "domain": dom_clean,
                "path": path,
            })
    if trust_list or fp:
        save_device_trust(finger_print=fp, trust_cookies=trust_list)


def save_cookies():
    try:
        _harvest_trust_cookies(session.cookies)
        data = [{"name": c.name, "value": c.value, "domain": c.domain,
                 "path": c.path} for c in session.cookies]
        COOKIE_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=1),
                               encoding="utf-8")
    except Exception:
        pass


def load_cookies():
    try:
        if COOKIE_FILE.exists():
            raw_list = json.loads(COOKIE_FILE.read_text(encoding="utf-8"))
            _harvest_trust_cookies(raw_list)
            for c in raw_list:
                ck = requests.cookies.create_cookie(
                    name=c["name"], value=c["value"],
                    domain=c.get("domain") or "ehall.seu.edu.cn",
                    path=c.get("path") or "/")
                session.cookies.set_cookie(ck)
            return True
    except Exception:
        pass
    return False


def save_device_trust(
    finger_print: str | None = None,
    user_agent: str | None = None,
    trust_cookies: list | None = None,
):
    """持久化浏览器捕获的可信设备指纹、TRUST_DEVICE_* Cookie 与 User-Agent"""
    global UA
    try:
        data = load_device_trust()
        if finger_print and not str(finger_print).startswith("stable_"):
            data["fingerPrint"] = finger_print
        if user_agent:
            data["userAgent"] = user_agent
            UA = user_agent
            session.headers.update({"User-Agent": UA})
        if trust_cookies:
            merged = {
                f"{c.get('name')}@{c.get('domain', '')}": c
                for c in (data.get("trustCookies") or [])
                if isinstance(c, dict) and c.get("name")
            }
            for c in trust_cookies:
                if isinstance(c, dict) and c.get("name") and c.get("value"):
                    key = f"{c['name']}@{c.get('domain', '')}"
                    merged[key] = c
                    suffix = c["name"][len("TRUST_DEVICE_"):] if c["name"].startswith("TRUST_DEVICE_") else ""
                    if suffix:
                        data["fingerPrint"] = suffix
            data["trustCookies"] = list(merged.values())
        DEVICE_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    except Exception:
        pass


def load_device_trust() -> dict:
    global UA
    try:
        if DEVICE_FILE.exists():
            data = json.loads(DEVICE_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                if data.get("userAgent"):
                    UA = data["userAgent"]
                    session.headers.update({"User-Agent": UA})
                return data
    except Exception:
        pass
    return {}


load_device_trust()

_ocr_state = {"ocr": None, "tried": False, "digit_idx": None, "alias_idx": None}
_ocr_lock = threading.Lock()


def get_ocr():
    """可选的 ddddocr 验证码识别(未安装则返回 None,使用手动模式)"""
    if not _ocr_state["tried"]:
        _ocr_state["tried"] = True
        try:
            import ddddocr
            # 不同版本类名大小写不同: DdddOcr / Ddddocr
            cls = getattr(ddddocr, "DdddOcr", None) or getattr(ddddocr, "Ddddocr")
            ocr = cls(show_ad=False)
            try:
                ocr.set_ranges(0)  # 0 表示纯数字 0-9
            except Exception:
                pass
            try:
                cs = ocr.ocr_engine.charset_manager.get_charset()
                _ocr_state["digit_idx"] = [cs.index(str(d)) for d in range(10)]
                lookalikes = {
                    0: "oOQD", 1: "lIi|L", 2: "zZ", 3: "", 4: "A",
                    5: "sS", 6: "bG", 7: "TY", 8: "B", 9: "gqp",
                }
                alias = {}
                for d, chars in lookalikes.items():
                    alias[d] = [cs.index(ch) for ch in chars if ch in cs]
                _ocr_state["alias_idx"] = alias
            except Exception:
                _ocr_state["digit_idx"] = None
            _ocr_state["ocr"] = ocr
        except Exception:
            _ocr_state["ocr"] = None
    return _ocr_state["ocr"]


def recognize_digits(ocr, img_bytes: bytes) -> str:
    """针对4位纯数字验证码的增强解码器:
    1. 直接在 ONNX 输出张量上仅截取 [blank] 与 10 个数字('0'-'9')的 logit 列,并融合形似字母(O->0, l/I->1, S->5, Z->2, B->8 等),彻底杜绝非数字字符。
    2. 当个别数字因干扰线导致得分略低于 blank(如之前只识别出 2 位 '38')时,通过自适应降低 blank 阈值 + 对比度增强 + 4峰/双连字拆分恢复完整 4 位纯数字。
    """
    digit_idx = _ocr_state.get("digit_idx")
    alias_idx = _ocr_state.get("alias_idx") or {}
    if not digit_idx:
        raw = (ocr.classification(img_bytes) or "").strip()
        digits = "".join(re.findall(r"\d", raw))
        return digits

    import io
    import numpy as np
    from PIL import Image, ImageOps

    engine = ocr.ocr_engine
    inp_name = engine.session.get_inputs()[0].name
    pil_img = Image.open(io.BytesIO(img_bytes))

    def _run_logits(img_obj):
        with _ocr_lock:
            arr = engine._preprocess_image(img_obj, False)
            out = engine.session.run(None, {inp_name: arr})[0]
        if len(out.shape) == 3:
            mat = out[:, 0, :] if out.shape[1] == 1 else out[0, :, :]
        else:
            mat = out
        blank_col = mat[:, 0]
        d_mat = np.empty((mat.shape[0], 10), dtype=mat.dtype)
        for d in range(10):
            col = mat[:, digit_idx[d]]
            for a_i in alias_idx.get(d, ()):
                col = np.maximum(col, mat[:, a_i] - 0.5)
            d_mat[:, d] = col
        return d_mat, blank_col

    def _ctc_segments(d_mat, blank_col, thresh=0.0):
        best_d = np.argmax(d_mat, axis=1)
        scores = np.max(d_mat, axis=1) - blank_col
        segs = []
        cur_d = -1
        cur_max_score = -1e9
        cur_peak_t = 0
        cur_len = 0
        for t in range(len(best_d)):
            if scores[t] >= thresh:
                d = int(best_d[t])
                if d == cur_d:
                    cur_len += 1
                    if scores[t] > cur_max_score:
                        cur_max_score = float(scores[t])
                        cur_peak_t = t
                else:
                    if cur_d != -1:
                        segs.append([str(cur_d), cur_max_score, cur_peak_t, cur_len])
                    cur_d = d
                    cur_max_score = float(scores[t])
                    cur_peak_t = t
                    cur_len = 1
            else:
                if cur_d != -1:
                    segs.append([str(cur_d), cur_max_score, cur_peak_t, cur_len])
                    cur_d = -1
        if cur_d != -1:
            segs.append([str(cur_d), cur_max_score, cur_peak_t, cur_len])
        return segs

    def _extract_at_least_4(d_mat, blank_col):
        best_segs = []
        for thresh in (0.0, -1.5, -3.0, -4.5, -6.0, -8.0, -10.5, -13.0, -16.0):
            segs = _ctc_segments(d_mat, blank_col, thresh)
            if len(segs) > len(best_segs):
                best_segs = segs
            if len(segs) == 4:
                return "".join(s[0] for s in segs), True
            if len(segs) > 4:
                # 若出现噪点多于4位,取峰值置信度最高的4个并按从左到右排列
                top4 = sorted(sorted(segs, key=lambda x: x[1], reverse=True)[:4], key=lambda x: x[2])
                return "".join(s[0] for s in top4), True

        # 若因相邻相同数字(如 '88')未插 blank 被合并为3段,将最宽的一段拆为双连数字
        if len(best_segs) == 3:
            widest_i = max(range(3), key=lambda i: (best_segs[i][3], best_segs[i][1]))
            chars = []
            for i, s in enumerate(best_segs):
                chars.append(s[0] * (2 if i == widest_i else 1))
            return "".join(chars), True

        # 兜底:按验证码图像水平4等分区域各取置信度峰值最高的一位数字
        T = d_mat.shape[0]
        best_d = np.argmax(d_mat, axis=1)
        scores = np.max(d_mat, axis=1) - blank_col
        start_t = 2 if T > 8 else 0
        end_t = T - 1 if T > 8 else T
        span = max(4, end_t - start_t)
        zone_chars = []
        for z in range(4):
            z0 = start_t + (span * z) // 4
            z1 = start_t + (span * (z + 1)) // 4
            if z1 <= z0:
                z1 = min(T, z0 + 1)
            best_t = z0 + int(np.argmax(scores[z0:z1]))
            zone_chars.append(str(int(best_d[best_t])))
        return "".join(zone_chars), False

    d_mat, blank_col = _run_logits(pil_img)
    # 1. 标准阈值直接出 4 位
    segs0 = _ctc_segments(d_mat, blank_col, 0.0)
    if len(segs0) == 4:
        return "".join(s[0] for s in segs0)

    # 2. 尝试对比度增强图
    try:
        enh_img = ImageOps.autocontrast(pil_img.convert("L"), cutoff=2)
        d_mat_e, blank_col_e = _run_logits(enh_img)
        segs_e0 = _ctc_segments(d_mat_e, blank_col_e, 0.0)
        if len(segs_e0) == 4:
            return "".join(s[0] for s in segs_e0)
    except Exception:
        d_mat_e, blank_col_e = None, None

    # 3. 自适应阈值与4区域峰值恢复
    code1, ok1 = _extract_at_least_4(d_mat, blank_col)
    if ok1:
        return code1
    if d_mat_e is not None:
        code2, ok2 = _extract_at_least_4(d_mat_e, blank_col_e)
        if ok2:
            return code2
    return code1


# ---------------- HTTP 接口封装 ----------------

def api_post_on(sess: requests.Session, lock: threading.RLock, path: str,
                data=None, timeout: float = 10, persist: bool = False):
    url = f"{BASE}/{path}"
    with lock:
        t_req = time.time()
        r = sess.post(url, data=data if data is not None else {},
                      headers=dict(API_HEADERS), timeout=timeout)
    _sync_offset_from_resp(r, t_req)
    if persist:
        # 主会话的 _WEU 等会随每个响应滚动,每次调用后持久化
        save_cookies()
    r.raise_for_status()
    return r


def api_post(path, data=None, timeout=10):
    return api_post_on(session, http_lock, path, data=data, timeout=timeout, persist=True)


def spawn_worker_session() -> tuple[requests.Session | None, str]:
    """利用当前已登录的 TGT 与零信任网关凭证,派生一个拥有独立 GS_SESSIONID 验证码槽位的新会话"""
    with http_lock:
        tgt_cookies = [c for c in session.cookies if c.name == "TGT" and c.value]
        base_cookies = list(session.cookies)
    if not tgt_cookies:
        return None, "当前无 TGT 票据(重新登录一次即可支持多会话派生)"

    ws = requests.Session()
    ws.trust_env = False
    ws.headers.update({"User-Agent": UA})
    adapter = requests.adapters.HTTPAdapter(pool_connections=4, pool_maxsize=8)
    ws.mount("https://", adapter)
    ws.mount("http://", adapter)
    for c in base_cookies:
        if c.name in ("GS_SESSIONID", "_WEU", "asessionid"):
            continue
        if c.name == "JSESSIONID" and "ehall.seu.edu.cn" in (c.domain or ""):
            continue
        ck = requests.cookies.create_cookie(
            name=c.name, value=c.value,
            domain=(c.domain or "ehall.seu.edu.cn").lstrip("."),
            path=c.path or "/",
        )
        ws.cookies.set_cookie(ck)
    for tc in (load_device_trust().get("trustCookies") or []):
        ck = requests.cookies.create_cookie(
            name=tc["name"], value=tc["value"],
            domain=(tc.get("domain") or "ehall.seu.edu.cn").lstrip("."),
            path=tc.get("path") or "/",
        )
        ws.cookies.set_cookie(ck)

    auth_hdrs = {
        "Origin": "https://auth.seu.edu.cn",
        "Referer": "https://auth.seu.edu.cn/dist/",
    }
    try:
        r1 = ws.post(f"{AUTH}/verifyTgt", json={"service": SERVICE}, headers=auth_hdrs, timeout=12)
        d1 = r1.json()
        if not (d1.get("success") and d1.get("redirectUrl")):
            return None, f"门户票据签发失败: {d1.get('info')}"
        ws.get(_normalize_redirect_url(d1["redirectUrl"]), allow_redirects=True, timeout=15)

        r2 = ws.get("https://ehall.seu.edu.cn/appShow?appId=5736122417335219",
                    allow_redirects=False, timeout=12)
        svc = r2.headers.get("Location", "")
        if "gsapp/sys/jzxxtjapp" not in svc:
            svc = "http://ehall.seu.edu.cn/gsapp/sys/jzxxtjapp/*default/index.do"

        r3 = ws.post(f"{AUTH}/verifyTgt", json={"service": svc}, headers=auth_hdrs, timeout=12)
        d3 = r3.json()
        if not (d3.get("success") and d3.get("redirectUrl")):
            return None, f"应用票据签发失败: {d3.get('info')}"
        ws.get(_normalize_redirect_url(d3["redirectUrl"]), allow_redirects=True, timeout=15)

        gs_vals = [c.value for c in ws.cookies if c.name == "GS_SESSIONID" and c.value]
        if not gs_vals:
            return None, "未获取到独立 GS_SESSIONID"
        return ws, gs_vals[0]
    except Exception as e:
        return None, str(e)


def calibrate_server_time(samples: int = 7, interval: float = 0.16) -> dict:
    """多样本跨秒边界高精度时间校准:
    连续采样 samples 次(总跨度 > 1s 以覆盖服务器 Date 头的整秒跳变边界)。
    对每个样本 i: S_i <= t_i + offset_true < S_i + 1
    取所有低延迟样本的区间交集 [max(S_i - t_i), min(S_i - t_i + 1)] 的中点,
    可将整秒 Date 头的校准误差从 ±0.5s 压缩到 ±0.08s 以内。
    """
    records = []
    url = f"{BASE}/hdyy/getSetting.do"
    for idx in range(samples):
        try:
            with http_lock:
                t0 = time.time()
                r = session.post(url, data={}, headers=dict(API_HEADERS), timeout=6)
                t1 = time.time()
            r.raise_for_status()
            d = r.headers.get("Date")
            if d:
                s_ts = parsedate_to_datetime(d).timestamp()
                t_mid = (t0 + t1) / 2.0
                rtt = t1 - t0
                records.append((s_ts - t_mid, rtt, s_ts))
        except Exception:
            pass
        if idx < samples - 1:
            time.sleep(interval)
    save_cookies()
    if not records:
        return {"ok": False, "samples": 0, "offset": state["server_offset"]}

    # 剔除高延迟离群点(保留 RTT <= 1.8 * 最小RTT + 0.08s 的样本)
    min_rtt = min(r[1] for r in records)
    good = [r for r in records if r[1] <= min_rtt * 1.8 + 0.08] or records

    # 每个样本给出真实偏移的上下界: raw_i <= offset_true < raw_i + 1.0
    low = max(r[0] for r in good)
    high = min(r[0] + 1.0 for r in good)
    offset = (low + high) / 2.0
    half_span = max(0.01, abs(high - low) / 2.0)

    state["server_offset"] = offset
    state["time_synced"] = True
    state["precision_synced"] = True
    return {
        "ok": True,
        "samples": len(good),
        "offset": offset,
        "precision": half_span,
        "min_rtt_ms": round(min_rtt * 1000, 1),
    }


def fetch_lectures():
    r = api_post("hdyy/queryActivityList.do?_=%d" % int(time.time() * 1000),
                 {"pageIndex": 1, "pageSize": 50, "sortField": "", "sortOrder": ""})
    data = r.json()
    items = []
    for it in (data.get("datas") or []):
        def _int(v):
            try:
                return int(v or 0)
            except (TypeError, ValueError):
                return 0
        items.append({
            "wid": it.get("WID"),
            "title": it.get("JZMC"),
            "category": it.get("JZXL_DISPLAY"),
            "speaker": it.get("ZJR"),
            "start_time": it.get("JZSJ"),
            "end_time": it.get("HDJSSJ"),
            "place": it.get("JZDD"),
            "total": _int(it.get("HDZRS")),
            "booked": _int(it.get("YYRS")),
            "book_open": it.get("YYKSSJ"),
            "book_end": it.get("YYJSSJ"),
            "fbzt": it.get("FBZT"),
        })
    state["last_lectures"] = items
    save_cookies()  # _WEU 等会随响应滚动,及时持久化
    return items


# ---------------- 账号密码直接登录(逆向 auth.seu.edu.cn 协议) ----------------

def do_login_direct(username: str, password: str):
    """
    1. getChiperKey 拿 RSA 公钥(-/+ 与 _// 等价替换的 base64)
    2. RSA PKCS#1 v1.5 加密密码(与前端 JSEncrypt 行为一致)
    3. casLogin 提交 JSON,拿 redirectUrl(内含 ST ticket),TGT cookie 自动入会话
    4. loginRedirect 跟随 302 链,ehall 会话 Cookie(GS_SESSIONID 等)自动入会话
    密码仅在内存中短暂存在,不落盘。
    """
    from Crypto.Cipher import PKCS1_v1_5
    from Crypto.PublicKey import RSA

    with http_lock:
        # 先从现有会话与持久化文件中提取 TRUST_DEVICE_* 可信设备 Cookie,绝不可在 clear() 时丢弃!
        _harvest_trust_cookies(session.cookies)
        trust = load_device_trust()
        trust_cookies = trust.get("trustCookies") or []

        session.cookies.clear()
        # 独立认证会话:预先注入 TRUST_DEVICE_<fingerPrint> Cookie,使服务端识别为已验证的可信设备
        temp = requests.Session()
        temp.trust_env = False  # 直连,绕过系统代理
        temp.headers.update({
            "Origin": "https://auth.seu.edu.cn",
            "Referer": "https://auth.seu.edu.cn/dist/",
            "User-Agent": UA,
        })
        fp_from_cookie = None
        for tc in trust_cookies:
            ck = requests.cookies.create_cookie(
                name=tc["name"],
                value=tc["value"],
                domain=(tc.get("domain") or "auth.seu.edu.cn").lstrip("."),
                path=tc.get("path") or "/",
            )
            temp.cookies.set_cookie(ck)
            session.cookies.set_cookie(ck)
            if tc["name"].startswith("TRUST_DEVICE_"):
                fp_from_cookie = tc["name"][len("TRUST_DEVICE_"):]

        # 1. 获取公钥(响应 Set-Cookie: CHIPER_UID)
        r = temp.post(f"{AUTH}/getChiperKey", json={}, timeout=15)
        r.raise_for_status()
        key_data = r.json()
        if not key_data.get("success"):
            raise RuntimeError("获取公钥失败: " + str(key_data.get("info")))
        # 服务端把标准 base64 的 + 替换成 -、/ 替换成 _(前端定制解码器 ma["-"]=62, ma["_"]=63)
        pk_b64 = key_data["publicKey"].replace("-", "+").replace("_", "/")
        key = RSA.import_key(base64.b64decode(pk_b64))

        # 2. RSA 加密密码(与前端 JSEncrypt pkcs1pad2 一致)
        cipher = PKCS1_v1_5.new(key)
        encrypted = base64.b64encode(cipher.encrypt(password.encode("utf-8"))).decode("ascii")
        del password  # 立即丢弃明文引用

        # 3. 提交登录(响应 Set-Cookie: TGT)
        # 必须保证 Cookie 中的 TRUST_DEVICE_<fp> 与 JSON 中的 fingerPrint 完全对应
        finger_print = fp_from_cookie or trust.get("fingerPrint") or hashlib.md5(
            (username + UA).encode("utf-8")).hexdigest()
        payload = {
            "service": SERVICE,
            "username": username,
            "password": encrypted,
            "captcha": "",
            "rememberMe": True,
            "loginType": "account",
            "wxBinded": False,
            "mobilePhoneNum": "",
            "fingerPrint": finger_print,
        }
        r = temp.post(f"{AUTH}/casLogin", json=payload, timeout=15)
        r.raise_for_status()
        data = r.json()
        if not data.get("success"):
            info = data.get("info") or json.dumps(data, ensure_ascii=False)[:120]
            if "非可信设备" in info or "二次验证" in info:
                raise RuntimeError(f"{info} —— 请点击右侧「当前浏览器新标签页登录」完成一次可信设备登录，后续将自动记住设备")
            raise RuntimeError(info)
        redirect_url = data.get("redirectUrl")
        if not redirect_url:
            raise RuntimeError("登录成功但未返回 redirectUrl")

        # 4. 转移认证 Cookie(TGT 等)到全局会话
        for c in temp.cookies:
            session.cookies.set_cookie(c)

        # 5. 解码并直接访问带 ST ticket 的 redirectUrl 建立门户会话(兼容 http%3A%2F%2F 编码形式与 aTrust :443 跳转)
        ru = _normalize_redirect_url(redirect_url)
        r = session.get(ru, allow_redirects=True, timeout=20)
        r.raise_for_status()

        # 6. 建立应用级会话:appShow 拿带 gid_ 的入口 → verifyTgt 换 ticket → 进应用
        _establish_app_session()
        save_cookies()  # 即使后面验证失败,也保留半成品会话便于诊断重试

        # 7. 验证会话
        try:
            fetch_lectures()
        except Exception as e:
            raise RuntimeError(f"登录流程完成但会话验证失败: {e}")

        state["login"] = "logged_in"
        state["login_msg"] = f"账号密码登录成功(用户 {username[:3]}***)"
        save_cookies()


# 浏览器导航请求头(已实测:带这些头逐跳访问应用入口,GS_SESSIONID/_WEU 正常签发)
DOC_HEADERS = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
    "Upgrade-Insecure-Requests": "1",
    "Sec-Fetch-Site": "same-origin",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-User": "?1",
    "Sec-Fetch-Dest": "document",
    "Accept-Language": "zh-CN,zh;q=0.9",
}


def _normalize_redirect_url(u: str) -> str:
    """将形如 http%3A%2F%2F... 的编码 URL 还原为标准 http(s):// URL"""
    from urllib.parse import unquote
    u = (u or "").strip()
    for _ in range(3):
        if u.startswith(("http://", "https://")):
            break
        nxt = unquote(u)
        if nxt == u:
            break
        u = nxt
    return u


def _follow_hops(url, max_hops=15):
    """跟随门户/aTrust网关 302 跳转链(不传 Sec-Fetch 导航头,避免触发 aTrust 网关返回 200 JS 拦截页)"""
    return session.get(_normalize_redirect_url(url), allow_redirects=True, timeout=25)


def _establish_app_session():
    """完成 门户→应用 的会话转换:
    1. 若门户尚未建立 asessionid,先用 TGT + SERVICE 建立门户会话
    2. GET appShow 拿带 t_s / gid_ 授权参数的应用入口 URL
    3. verifyTgt:用 TGT 换取绑定应用 service 的 ST ticket
    4. GET 带 ticket 的 redirectUrl → 签发 GS_SESSIONID / _WEU
    """
    from urllib.parse import unquote

    def has_app_session():
        return any(c.name == "GS_SESSIONID" and c.value for c in session.cookies)

    if has_app_session():
        _trace("应用会话已存在(GS_SESSIONID)")
        return True

    # ⓪ appShow:门户的应用入口网关,签发带 t_s / gid_ 授权参数的应用 URL
    service = None
    try:
        r = session.get("https://ehall.seu.edu.cn/appShow?appId=5736122417335219",
                        allow_redirects=False, timeout=25)
        loc = r.headers.get("Location", "")
        _trace(f"⓪ appShow → {r.status_code}"
               + (f" Location: {loc[:180]}" if loc else ""))
        if loc and "gsapp/sys/jzxxtjapp" in loc:
            service = loc
        elif loc and ("/login" in loc or "auth.seu.edu.cn" in loc):
            # 门户会话尚未建立:先用 TGT 建立门户会话再调一次 appShow
            r_p = session.post(
                f"{AUTH}/verifyTgt",
                json={"service": SERVICE},
                headers={
                    "Origin": "https://auth.seu.edu.cn",
                    "Referer": "https://auth.seu.edu.cn/dist/",
                },
                timeout=20,
            )
            d_p = r_p.json()
            if d_p.get("success") and d_p.get("redirectUrl"):
                _follow_hops(d_p["redirectUrl"])
                r2 = session.get("https://ehall.seu.edu.cn/appShow?appId=5736122417335219",
                                 allow_redirects=False, timeout=25)
                loc2 = r2.headers.get("Location", "")
                _trace(f"⓪-重试 appShow → {r2.status_code} Location: {loc2[:180]}")
                if loc2 and "gsapp/sys/jzxxtjapp" in loc2:
                    service = loc2
    except Exception as e:
        _trace(f"⓪ appShow 异常: {e}")

    if not service:
        # 兜底:直接访问应用入口,期望 302 到登录页并解析 service
        service = "http://ehall.seu.edu.cn/gsapp/sys/jzxxtjapp/*default/index.do"
        try:
            r = session.get(APP_PAGE, allow_redirects=False, timeout=25)
            loc = r.headers.get("Location", "")
            _trace(f"① GET 应用入口 → {r.status_code}"
                   + (f" Location: {loc[:180]}" if loc else ""))
            if "service=" in loc:
                service = unquote(loc.split("service=", 1)[1])
                _trace(f"① 解析 service: {service[:180]}")
        except Exception as e:
            _trace(f"① GET 应用入口异常: {e}")

    # verifyTgt:TGT 换应用专属 ST ticket
    try:
        r = session.post(
            f"{AUTH}/verifyTgt",
            json={"service": service},
            headers={
                "Origin": "https://auth.seu.edu.cn",
                "Referer": "https://auth.seu.edu.cn/dist/",
                "User-Agent": UA,
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            timeout=20)
        _trace(f"② verifyTgt → {r.status_code}: {r.text[:180]}")
        data = r.json()
        if data.get("success") and data.get("redirectUrl"):
            # 带 ticket 访问应用入口,跟随 302,签发 GS_SESSIONID / _WEU
            r = _follow_hops(data["redirectUrl"])
            _trace(f"③ GET 带 ticket 入口(逐跳) → {r.status_code} 最终: {r.url[:160]}")
    except Exception as e:
        _trace(f"②③ verifyTgt/带ticket访问异常: {e}")

    if not has_app_session():
        # 最后兜底:直接走应用入口完整跳转链
        try:
            r = _follow_hops(APP_PAGE)
            _trace(f"④ 兜底 GET 应用入口(逐跳) → {r.status_code} 最终: {r.url[:160]}")
        except Exception as e:
            _trace(f"④ 兜底异常: {e}")
    _trace(f"⑤ 应用会话结果: {'成功' if has_app_session() else '失败'} | "
           f"当前Cookie: {', '.join(sorted({c.name for c in session.cookies}))}")
    return has_app_session()


# ---------------- 登录(常驻持久化浏览器 + 同窗口新建标签页完成 SSO) ----------------

_browser_cmd_event = threading.Event()
_browser_worker_lock = threading.Lock()
_browser_worker_started = False
_pending_login_gen: int | None = None


def _clear_stale_app_cookies(context):
    """在打开新登录标签页前,仅清除 ehall 下可能已过期的 GS_SESSIONID / _WEU,
    保留 auth.seu.edu.cn 的 TGT、可信设备 Cookie 与 localStorage,既防止误读旧 Cookie 又保持可信设备免二次验证。
    """
    try:
        if hasattr(context, "clear_cookies"):
            try:
                context.clear_cookies(name="GS_SESSIONID")
                context.clear_cookies(name="_WEU")
                return
            except TypeError:
                pass
        # 兼容不支持按 name 过滤的旧版 Playwright:重设过期时间覆盖
        for name in ("GS_SESSIONID", "_WEU"):
            for path in ("/gsapp/", "/"):
                context.add_cookies([{
                    "name": name, "value": "", "domain": "ehall.seu.edu.cn",
                    "path": path, "expires": 1,
                }])
    except Exception:
        pass


def _sync_trust_from_page(page):
    """从浏览器获取真实 User-Agent"""
    try:
        ua = page.evaluate("() => navigator.userAgent")
        if ua:
            save_device_trust(user_agent=ua)
    except Exception:
        pass


def _attach_cas_sniffer(page):
    """监听浏览器向 auth.seu.edu.cn/auth/casback/casLogin 发出的请求,自动捕获真实可信 fingerPrint"""
    def _on_req(req):
        try:
            if "casLogin" in req.url and req.method == "POST":
                raw = req.post_data
                if raw:
                    body = json.loads(raw)
                    fp = body.get("fingerPrint")
                    if fp:
                        save_device_trust(finger_print=fp, user_agent=req.headers.get("user-agent"))
        except Exception:
            pass
    page.on("request", _on_req)


def _find_console_page(context):
    """查找当前浏览器窗口中已打开的 127.0.0.1:8787 控制台标签页"""
    for pg in context.pages:
        try:
            if not pg.is_closed() and ("127.0.0.1:8787" in pg.url or "localhost:8787" in pg.url):
                return pg
        except Exception:
            pass
    return None


def _browser_worker_loop(open_console_on_start: bool = True):
    """常驻浏览器管理线程:
    1. 使用 .browser_profile 持久化目录启动单个浏览器窗口(永久保留可信设备状态与登录记忆)。
    2. 收到登录指令时,直接在当前浏览器窗口内新建一个 Tab 标签页(context.new_page())打开东大登录页。
    3. 登录完成后提取 Cookie,仅自动关闭该登录 Tab 标签页并切回抢座控制台 Tab。
    """
    global _pending_login_gen
    try:
        from playwright.sync_api import sync_playwright
    except Exception as e:
        if _pending_login_gen is not None:
            state["login"] = "failed"
            state["login_msg"] = f"未安装 Playwright: {e}"
            state["browser_waiting"] = False
        return

    BROWSER_PROFILE_DIR.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        context = None
        login_page = None

        def _ensure_context(open_console: bool = True):
            nonlocal context
            alive = False
            if context is not None:
                try:
                    _ = context.pages
                    alive = len([pg for pg in context.pages if not pg.is_closed()]) > 0
                except Exception:
                    alive = False
            if not alive:
                if context is not None:
                    try:
                        context.close()
                    except Exception:
                        pass
                # 清理可能残留的锁文件
                for lock_name in ("SingletonLock", "SingletonCookie", "SingletonSocket"):
                    lock_p = BROWSER_PROFILE_DIR / lock_name
                    if lock_p.exists():
                        try:
                            lock_p.unlink()
                        except Exception:
                            pass
                kwargs = dict(
                    user_data_dir=str(BROWSER_PROFILE_DIR),
                    headless=False,
                    no_viewport=True,
                    args=["--disable-blink-features=AutomationControlled"],
                )
                try:
                    context = p.chromium.launch_persistent_context(channel="msedge", **kwargs)
                except Exception:
                    context = p.chromium.launch_persistent_context(channel="chrome", **kwargs)

            if open_console and _find_console_page(context) is None:
                active = [pg for pg in context.pages if not pg.is_closed()]
                first_pg = active[0] if (active and active[0].url in ("about:blank", "", "chrome://newtab/", "edge://newtab/")) else context.new_page()
                try:
                    first_pg.goto(CONSOLE_URL, wait_until="domcontentloaded", timeout=15000)
                except Exception:
                    pass
                _sync_trust_from_page(first_pg)
            return context

        if open_console_on_start:
            try:
                _ensure_context(open_console=True)
            except Exception:
                import webbrowser
                webbrowser.open(CONSOLE_URL)

        while True:
            # 空闲时轻推 Playwright 事件循环,保持常驻窗口响应
            if _pending_login_gen is None:
                if context is not None:
                    try:
                        active = [pg for pg in context.pages if not pg.is_closed()]
                        if active:
                            active[0].wait_for_timeout(200)
                        else:
                            _browser_cmd_event.wait(0.25)
                    except Exception:
                        _browser_cmd_event.wait(0.25)
                else:
                    _browser_cmd_event.wait(0.25)
                if not _browser_cmd_event.is_set() and _pending_login_gen is None:
                    continue

            _browser_cmd_event.clear()
            my_gen = _pending_login_gen
            if my_gen is None:
                continue
            _pending_login_gen = None

            # ---------- 开始在当前浏览器窗口新建标签页登录 ----------
            try:
                state["login"] = "processing"
                state["browser_waiting"] = True
                state["login_msg"] = "正在当前浏览器打开新标签页…"
                ctx = _ensure_context(open_console=True)

                # 若上一次残留了未关闭的登录标签页,先将其关闭
                if login_page is not None and not login_page.is_closed():
                    try:
                        login_page.close()
                    except Exception:
                        pass

                _clear_stale_app_cookies(ctx)

                # 在当前浏览器窗口直接新建一个 Tab 标签页
                login_page = ctx.new_page()
                _attach_cas_sniffer(login_page)
                tab_closed = {"closed": False}
                login_page.on("close", lambda *_: tab_closed.__setitem__("closed", True))

                def _is_tab_closed():
                    if tab_closed["closed"] or login_page.is_closed():
                        return True
                    try:
                        return len([pg for pg in ctx.pages if not pg.is_closed()]) == 0
                    except Exception:
                        return True

                try:
                    login_page.bring_to_front()
                except Exception:
                    pass
                try:
                    login_page.goto(APP_PAGE, wait_until="domcontentloaded", timeout=60000)
                except Exception:
                    pass

                if state["login_gen"] != my_gen:
                    continue
                if _is_tab_closed():
                    state["login"] = "failed"
                    state["login_msg"] = "登录标签页已关闭,请重新点击登录"
                    continue

                state["login_msg"] = "请在当前浏览器新打开的标签页中完成登录(登录成功将自动关闭该标签页)"
                deadline = time.time() + 600
                ok = False
                closed_early = False
                retried_clean = False
                cookies = []

                while time.time() < deadline:
                    if state["login_gen"] != my_gen or _pending_login_gen is not None:
                        break
                    if _is_tab_closed():
                        closed_early = True
                        break
                    try:
                        cookies = ctx.cookies()
                    except Exception:
                        closed_early = True
                        break
                    names = {c["name"] for c in cookies}
                    if "GS_SESSIONID" in names and "_WEU" in names:
                        # 稍等 250ms 确保最后一次 302 的 Set-Cookie 全部落稳
                        try:
                            login_page.wait_for_timeout(250)
                            cookies = ctx.cookies()
                        except Exception:
                            pass
                        _sync_trust_from_page(login_page)
                        # 提取并立刻验证一次;若浏览器里旧 TGT 换出的会话无效则清掉旧 TGT 重载一次登录页
                        with http_lock:
                            session.cookies.clear()
                            for c in cookies:
                                dom = c.get("domain") or ""
                                if "seu.edu.cn" not in dom:
                                    continue
                                ck = requests.cookies.create_cookie(
                                    name=c["name"], value=c["value"],
                                    domain=dom.lstrip("."),
                                    path=c.get("path") or "/",
                                )
                                session.cookies.set_cookie(ck)
                        try:
                            fetch_lectures()
                            ok = True
                            break
                        except Exception:
                            if not retried_clean:
                                retried_clean = True
                                _clear_stale_app_cookies(ctx)
                                try:
                                    ctx.clear_cookies(name="TGT")
                                except Exception:
                                    pass
                                try:
                                    login_page.goto(APP_PAGE, wait_until="domcontentloaded", timeout=60000)
                                except Exception:
                                    pass
                                continue
                    try:
                        login_page.wait_for_timeout(400)
                    except Exception:
                        closed_early = True
                        break

                if state["login_gen"] != my_gen or _pending_login_gen is not None:
                    if login_page and not login_page.is_closed():
                        try:
                            login_page.close()
                        except Exception:
                            pass
                    continue

                if closed_early or (not ok and _is_tab_closed()):
                    state["login"] = "failed"
                    state["login_msg"] = "登录标签页已关闭,请重新点击登录"
                    continue

                if not ok:
                    state["login"] = "failed"
                    state["login_msg"] = "登录超时(10分钟),请重新点击登录"
                    if login_page and not login_page.is_closed():
                        try:
                            login_page.close()
                        except Exception:
                            pass
                    continue

                # 登录成功:保存 Cookie,仅关闭登录标签页并切回抢座控制台标签页
                state["login"] = "logged_in"
                state["login_msg"] = "登录成功!已自动提取 Cookie 并切回控制台(可信设备状态已保存)"
                save_cookies()
                if login_page and not login_page.is_closed():
                    try:
                        login_page.close()
                    except Exception:
                        pass
                console_pg = _find_console_page(ctx)
                if console_pg and not console_pg.is_closed():
                    try:
                        console_pg.bring_to_front()
                    except Exception:
                        pass
            except Exception as e:
                if state["login_gen"] == my_gen:
                    state["login"] = "failed"
                    state["login_msg"] = f"浏览器标签页登录异常: {e}"
            finally:
                if state["login_gen"] == my_gen and _pending_login_gen is None:
                    state["browser_waiting"] = False


def ensure_browser_worker(open_console: bool = False):
    global _browser_worker_started
    with _browser_worker_lock:
        if not _browser_worker_started:
            _browser_worker_started = True
            threading.Thread(target=_browser_worker_loop, args=(open_console,), daemon=True).start()


def do_login(my_gen: int):
    global _pending_login_gen
    _pending_login_gen = my_gen
    ensure_browser_worker(open_console=False)
    _browser_cmd_event.set()


# ---------------- 抢座任务(预装首弹 + 3连突发桶 + 冷却期重叠拉码流水线) ----------------
# 实测东大服务端规则:
# 1. 验证码在服务端 Redis 按「学号」全局唯一存储(非按 Cookie),多会话并发拉码会互相覆盖自毁;
# 2. 任意 200 JSON 响应(含未开放/已满)均一次性销毁当前验证码;唯独 Nginx 502/503/504 未进业务层不销毁验证码;
# 3. 服务端令牌桶:初始突发容量 = 3 发,持续恢复速率 = 1.00s/发;高于此速率触发"请求过于频繁"及 Nginx 503。

class Task:
    def __init__(self, wid, title, mode, start_ts, lead, max_attempts, full_retry, cadence=1.02):
        self.wid = wid
        self.title = title
        self.mode = mode  # auto | manual
        self.start_ts = start_ts          # 服务器时钟的开抢时刻(epoch 秒)
        self.lead = lead                  # 提前量(秒)
        self.max_attempts = max_attempts
        self.full_retry = full_retry      # 人数已满时是否继续重试
        self.cadence = max(0.5, min(5.0, float(cadence or 1.02)))
        # 目标触发时刻直接以校准后的服务器时间为基准
        self.target_ts = start_ts - lead
        self.state = "waiting"            # waiting | running | done | failed
        self.log = []
        self.captcha = None                # 最近一次验证码图(data URI)
        self.awaiting_input = False
        self.input_event = threading.Event()
        self.input_value = None
        self.result = None
        self.stop_flag = False
        self.done_event = threading.Event()
        self._state_lock = threading.Lock()
        self.attempts = 0
        self.valid_hits = 0               # 成功穿透限流进入业务层的有效请求数
        self.vcode_fails = 0
        self.run_started_at: float | None = None
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def add_log(self, msg):
        srv_str = datetime.fromtimestamp(server_now()).strftime("%H:%M:%S.%f")[:-3]
        with self._state_lock:
            self.log.append(f"[服务器 {srv_str}] {msg}")
            del self.log[:-250]

    def fail(self, msg):
        with self._state_lock:
            if self.state in ("done", "failed"):
                return
            self.state = "failed"
            self.result = {"success": False, "msg": msg}
            self.done_event.set()
        self.add_log(f"❌ 任务结束: {msg}")

    def succeed(self, msg, log_msg=None):
        with self._state_lock:
            if self.state == "done":
                return
            self.state = "done"
            self.result = {"success": True, "msg": msg}
            self.done_event.set()
        self.add_log(log_msg or f"🎉 {msg}")

    def submit_captcha(self, code):
        self.input_value = code
        self.awaiting_input = False
        self.input_event.set()

    # ---- 主循环 ----
    def run(self):
        try:
            self._run_impl()
        except Exception as e:
            self.fail(f"任务异常中断: {e}")

    def _run_impl(self):
        MAX_CODE_REUSES = 8
        ocr = get_ocr()
        if self.mode == "auto" and ocr is None:
            self.add_log("⚠ 未安装 ddddocr,自动模式退化为手动输入")
            self.mode = "manual"

        if not state.get("precision_synced"):
            cal = calibrate_server_time(samples=6, interval=0.17)
        else:
            cal = None
        self.add_log(f"任务创建: {self.title[:40]}")
        self.add_log(f"模式: {'自动OCR·重叠流水线' if self.mode == 'auto' else '手动输入'} | "
                     f"目标服务器时间: {datetime.fromtimestamp(self.start_ts)} | "
                     f"提前 {self.lead}s | 稳态节拍 {self.cadence:.2f}s (时间差 {state['server_offset']:+.3f}s)")
        if cal and cal.get("ok"):
            self.add_log(f"⏱ 初始多样本对表完成: 采样 {cal['samples']} 次, "
                         f"时间差 {state['server_offset']:+.3f}s (±{cal['precision']:.2f}s, 最低RTT {cal['min_rtt_ms']}ms)")

        pre_synced = False
        prefetch_done = False
        prefetched_code = None
        last_keepalive = time.time()

        while server_now() < self.target_ts:
            if self.stop_flag:
                return self.fail("已手动停止")
            self.state = "waiting"
            rem = self.target_ts - server_now()

            # 临开抢前 15~22 秒:连续 7 次采样跨秒边界做高精度校准;长等待期间每 4 分钟校准并保活会话
            if (15.0 < rem <= 22.0 and not pre_synced) or (rem > 30.0 and time.time() - last_keepalive >= 240.0):
                is_final_cal = rem <= 22.0
                if is_final_cal:
                    pre_synced = True
                last_keepalive = time.time()
                n_samples = 7 if is_final_cal else 4
                cal = calibrate_server_time(samples=n_samples, interval=0.16)
                if cal.get("ok"):
                    tag = "临抢前高精度校准" if is_final_cal else "定时校准保活"
                    self.add_log(f"⏱ {tag}: 连续采样 {cal['samples']} 次, "
                                 f"时间差 {state['server_offset']:+.3f}s (±{cal['precision']:.2f}s, 最低RTT {cal['min_rtt_ms']}ms)")
                rem = self.target_ts - server_now()

            # 临开抢前 3.0 秒:提前拉好第 1 发验证码并预热 HTTPS 长连接,且留足令牌桶恢复时间
            if not prefetch_done and 1.2 < rem <= 3.5 and self.mode == "auto" and ocr is not None:
                prefetch_done = True
                try:
                    prefetched_code = self.get_code_on(session, http_lock, True, "", ocr, quiet=True)
                except requests.HTTPError as e:
                    status = e.response.status_code if e.response is not None else 0
                    if status == 401:
                        return self.fail("登录会话已失效(401):请在页面重新登录后再启动任务")
                    self.add_log(f"首弹预装遇 HTTP({status}),到点后再拉取")
                    prefetched_code = None
                if prefetched_code:
                    self.add_log(f"⚡ 首弹验证码预装就绪 [{prefetched_code}],TLS长连接已预热,等待到点 0ms 瞬发!")
                rem = self.target_ts - server_now()

            if rem <= 0:
                break
            time.sleep(min(0.25, max(0.008, rem)))

        if self.stop_flag:
            return self.fail("已手动停止")

        self.state = "running"
        self.run_started_at = time.time()
        self.add_log("⏰ 服务器时间已到点,启动「3连突发 + 冷却期重叠拉码流水线」!")

        cached_code = prefetched_code
        code_reuses = 0
        burst_used = 0           # 前 3 发可利用服务端初始突发令牌桶(0.60s 快速连发)
        next_fire_ts = 0.0       # 下一次允许发送 yySave.do 的本机最早时刻(重叠拉码在此期间并行完成)

        try:
            for i in range(self.max_attempts):
                if self.stop_flag or self.done_event.is_set():
                    return self.fail("已手动停止")

                # 1. 在等待令牌桶冷却的同时重叠拉取并识别下一张验证码(把拉图+OCR耗时完全藏进冷却期!)
                code = cached_code
                if not code:
                    try:
                        code = self.get_code_on(session, http_lock, True, "", ocr)
                    except requests.HTTPError as e:
                        status = e.response.status_code if e.response is not None else 0
                        if status == 401:
                            return self.fail("登录会话已失效(401):请在页面重新登录后再启动任务")
                        self.add_log(f"拉取验证码 HTTP({status}),0.55s后重试")
                        self.done_event.wait(0.55)
                        continue
                    code_reuses = 0
                if not code:
                    continue

                # 2. 若拉完码后距离安全发包时刻还差一点时间,精准补齐剩余毫秒,绝不踩爆服务端防刷器
                wait_rem = next_fire_ts - time.time()
                if wait_rem > 0:
                    if self.done_event.wait(wait_rem) or self.stop_flag:
                        return self.fail("已手动停止")

                self.attempts = i + 1
                t_send = time.time()
                try:
                    resp = api_post_on(
                        session, http_lock,
                        "hdyy/yySave.do?_=%d" % int(t_send * 1000),
                        {"paramJson": json.dumps({"HD_WID": self.wid, "vcode": code}, ensure_ascii=False)},
                        timeout=4.5,
                        persist=False,
                    )
                    try:
                        data = resp.json()
                    except Exception:
                        # 网关返回非 JSON HTML 错误页:未进 Java 业务层,验证码未销毁
                        code_reuses += 1
                        if code_reuses <= MAX_CODE_REUSES and code:
                            cached_code = code
                            self.add_log(f"网关非JSON响应,0.55s后复用[{code}]重试({code_reuses}/{MAX_CODE_REUSES})")
                        else:
                            cached_code = None
                            self.add_log("网关非JSON响应,刷新验证码继续重试")
                        next_fire_ts = time.time() + 0.55
                        continue

                    # 注意:实测只要收到服务端 200 JSON,Redis 中的验证码已被一次性销毁,必须清空拉新码!
                    cached_code = None

                    if data.get("success"):
                        self.valid_hits += 1
                        self.succeed("预约成功!", f"🎉 预约成功!! (第{self.attempts}次尝试)")
                        return

                    msg = data.get("msg") or json.dumps(data, ensure_ascii=False)[:100]
                    self.add_log(f"第{self.attempts}次: {msg}")

                    if "已预约" in msg or "重复" in msg:
                        self.valid_hits += 1
                        self.succeed("已有预约: " + msg, f"🎉 已有预约: {msg}")
                        return

                    if "频繁" in msg:
                        # 触发服务端滑动窗口限流:立即退避 1.18s 清空惩罚窗口
                        burst_used = 99
                        next_fire_ts = t_send + 1.18
                        continue

                    # 成功进入业务层(未触发"频繁"):计数有效穿透
                    self.valid_hits += 1
                    burst_used += 1
                    # 前 2 次重试可利用服务端初始 3 令牌突发桶(0.62s 极速补枪),之后稳定卡在 cadence(1.02s) 100% 穿透
                    step_interval = min(0.62, self.cadence) if burst_used < 3 else self.cadence
                    next_fire_ts = t_send + step_interval

                    if "验证码" in msg:
                        self.vcode_fails += 1
                        if self.mode == "auto" and self.vcode_fails >= 6:
                            self.mode = "manual"
                            self.add_log("⚠ 自动OCR连续6次验证码错误,已自动切换为手动输入模式")
                        continue
                    if "满" in msg:
                        if not self.full_retry:
                            return self.fail(msg)
                        continue
                    if any(k in msg for k in ("未开放", "未开始", "不在", "时间", "开始")):
                        self.vcode_fails = 0
                        continue
                except requests.HTTPError as e:
                    status = e.response.status_code if e.response is not None else 0
                    if status == 401:
                        return self.fail("登录会话已失效(401):请在页面重新登录后再启动任务")
                    if status in (500, 502, 503, 504):
                        # 实测 Nginx 503 未到达 Java 层,Redis 验证码未销毁;等待 0.55s 避开 Nginx 单IP限流后直接重发!
                        code_reuses += 1
                        if code_reuses <= MAX_CODE_REUSES and code:
                            cached_code = code
                            self.add_log(f"⚡ 遇到服务器 {status} 拥堵,0.55s后复用[{code}]重发({code_reuses}/{MAX_CODE_REUSES})")
                        else:
                            cached_code = None
                            self.add_log(f"遇到服务器 {status} 拥堵,刷新验证码继续重试")
                        next_fire_ts = time.time() + 0.55
                    else:
                        cached_code = None
                        self.add_log(f"HTTP错误({status}): {e}")
                        next_fire_ts = time.time() + 0.6
                except requests.RequestException as e:
                    code_reuses += 1
                    cached_code = code if (code and code_reuses <= 3) else None
                    self.add_log(f"网络超时/波动: {e}")
                    next_fire_ts = time.time() + 0.5
                except Exception as e:
                    cached_code = None
                    self.add_log(f"异常: {e}")
                    next_fire_ts = time.time() + 0.5
        finally:
            save_cookies()

        if self.state not in ("done", "failed"):
            self.fail("达到最大尝试次数,仍未成功")

    # ---- 取一张验证码(返回 b64;同时更新 self.captcha 供页面显示) ----
    def _fetch_vcode_b64_on(self, ws: requests.Session, wlock: threading.RLock,
                            is_main: bool, prefix: str):
        try:
            resp = api_post_on(ws, wlock, "hdyy/vcode.do?_=%d" % int(time.time() * 1000),
                               timeout=3.5, persist=False)
            data = resp.json()
        except requests.HTTPError as e:
            status = e.response.status_code if e.response is not None else 0
            if status == 401:
                raise
            if status in (500, 502, 503, 504):
                self.add_log(f"{prefix}⚡ 拉取验证码遇服务器 {status} 拥堵,0.55s后重试")
                self.done_event.wait(0.55)
            else:
                self.add_log(f"{prefix}拉取验证码 HTTP({status}): {e}")
                self.done_event.wait(0.4)
            return None
        except Exception as e:
            self.add_log(f"{prefix}获取验证码失败: {e}")
            self.done_event.wait(0.15)
            return None
        if not data.get("success"):
            self.add_log(f"{prefix}获取验证码失败(success=false)")
            time.sleep(0.15)
            return None
        img = data.get("result") or ""
        if img.startswith("data:"):
            b64 = img.split(",", 1)[1]
            self.captcha = img
        else:
            b64 = img
            self.captcha = "data:image/png;base64," + img
        return b64

    # ---- 获取验证码(auto: OCR + 4位数字校验 / manual: 等待网页输入) ----
    def get_code_on(self, ws: requests.Session, wlock: threading.RLock,
                    is_main: bool, prefix: str, ocr, quiet: bool = False):
        b64 = self._fetch_vcode_b64_on(ws, wlock, is_main, prefix)
        if not b64:
            return None

        if self.mode == "auto" and ocr is not None:
            code = None
            for round_i in range(3):
                if self.done_event.is_set() or self.stop_flag:
                    return None
                try:
                    code = recognize_digits(ocr, base64.b64decode(b64))
                    code = (code or "").strip().replace(" ", "")
                except Exception as e:
                    self.add_log(f"{prefix}OCR 失败: {e}")
                    code = None
                if code and re.fullmatch(r"\d{4,}", code):
                    code = code[:4]
                    if not quiet:
                        self.add_log(f"{prefix}OCR 识别: {code}")
                    return code
                self.add_log(f"{prefix}OCR 结果 {code!r} 不是4位数字,刷新重试({round_i + 1}/3)")
                b64 = self._fetch_vcode_b64_on(ws, wlock, is_main, prefix)
                if not b64:
                    return None
            return None

        # 手动输入
        self.awaiting_input = True
        self.input_event.clear()
        self.add_log("⌨ 等待在网页中输入验证码(4位数字)…")
        if self.input_event.wait(180):
            v = (self.input_value or "").strip()
            self.input_value = None
            return v or None
        self.awaiting_input = False
        self.add_log("输入超时(180s),跳过本轮")
        return None


current_task: Task | None = None
task_lock = threading.Lock()


# ---------------- FastAPI 路由 ----------------

app = FastAPI(title="SEU 素质讲座抢座助手")


@app.get("/")
def index():
    return FileResponse(
        ROOT / "static" / "index.html",
        headers={"Cache-Control": "no-store, no-cache, must-revalidate", "Pragma": "no-cache"},
    )


class DirectLogin(BaseModel):
    username: str
    password: str


@app.post("/api/login/direct")
def login_direct(d: DirectLogin):
    """账号密码直接登录(无需打开浏览器)"""
    if state["login"] == "processing" and not state.get("browser_waiting"):
        return JSONResponse({"ok": False, "msg": "登录进行中,请稍候"}, status_code=400)
    if not d.username.strip() or not d.password:
        return JSONResponse({"ok": False, "msg": "请输入账号和密码"}, status_code=400)
    state["login_gen"] += 1
    state["browser_waiting"] = False
    state["login"] = "processing"
    state["login_msg"] = "正在提交登录…"
    try:
        do_login_direct(d.username.strip(), d.password)
        return {"ok": True, "msg": state["login_msg"]}
    except Exception as e:
        state["login"] = "failed"
        state["login_msg"] = f"登录失败: {e}"
        return JSONResponse({"ok": False, "msg": state["login_msg"]}, status_code=400)


@app.on_event("startup")
def _on_startup():
    """服务启动后自动拉起常驻持久化浏览器窗口并打开控制台页面"""
    def _delayed_open():
        time.sleep(0.8)
        ensure_browser_worker(open_console=True)
    threading.Thread(target=_delayed_open, daemon=True).start()


@app.post("/api/login/start")
def login_start():
    if state["login"] == "processing" and not state.get("browser_waiting"):
        return {"ok": False, "msg": "登录进行中,请稍候"}
    state["login_gen"] += 1
    my_gen = state["login_gen"]
    do_login(my_gen)
    return {"ok": True}


@app.get("/api/login/status")
def login_status():
    return {
        "login": state["login"],
        "msg": state["login_msg"],
        "cookie_count": len(session.cookies) if state["login"] == "logged_in" else 0,
    }


@app.get("/api/debug/state")
def debug_state():
    """诊断:当前 Cookie 概况 + 应用会话/讲座接口可用性(不泄露 Cookie 值)"""
    names = sorted({f"{c.name}@{c.domain}{c.path}" for c in session.cookies})
    result = {"cookies": names, "app_page": None, "lectures": None}
    try:
        r = session.get(APP_PAGE, allow_redirects=True, timeout=20)
        result["app_page"] = {"status": r.status_code, "url": r.url[:120]}
    except Exception as e:
        result["app_page"] = {"error": str(e)[:200]}
    try:
        items = fetch_lectures()
        result["lectures"] = {"ok": True, "count": len(items)}
    except Exception as e:
        result["lectures"] = {"error": str(e)[:200]}
    return result


def _is_task_critical() -> bool:
    """抢座冲刺期(正在抢或距开抢 <= 25s)暂停后台讲座列表刷新抢锁,将带宽 100% 留给抢座引擎"""
    t = current_task
    if not t:
        return False
    if t.state == "running":
        return True
    if t.state == "waiting" and (t.target_ts - server_now()) <= 25.0:
        return True
    return False


@app.get("/api/lectures")
def lectures():
    if state["login"] != "logged_in":
        return JSONResponse({"ok": False, "msg": "尚未登录"}, status_code=400)
    if _is_task_critical() and "last_lectures" in state:
        return {"ok": True, "items": state["last_lectures"]}
    try:
        return {"ok": True, "items": fetch_lectures()}
    except Exception as e:
        return JSONResponse({"ok": False, "msg": f"查询失败: {e}"}, status_code=500)


@app.get("/api/time")
def time_sync():
    """多样本跨秒边界同步服务器时间,得到高精度的 本地->服务器 偏移"""
    if state["login"] != "logged_in":
        return JSONResponse({"ok": False, "msg": "尚未登录"}, status_code=400)
    if _is_task_critical():
        return {
            "ok": True,
            "offset": round(state["server_offset"], 3),
            "server_time": datetime.fromtimestamp(server_now()).strftime("%Y-%m-%d %H:%M:%S"),
        }
    try:
        # 首次对表连续采样 6 次跨越整秒跳变边界;后续常规轮询采样 3 次维护精度
        n = 3 if state.get("precision_synced") else 6
        cal = calibrate_server_time(samples=n, interval=0.17)
        if not cal.get("ok"):
            api_post("hdyy/getSetting.do")
        return {
            "ok": True,
            "offset": round(state["server_offset"], 3),
            "server_time": datetime.fromtimestamp(server_now()).strftime("%Y-%m-%d %H:%M:%S"),
        }
    except Exception as e:
        return JSONResponse({"ok": False, "msg": str(e)}, status_code=500)


class TaskStart(BaseModel):
    wid: str
    title: str = ""
    mode: str = "manual"          # manual | auto
    start_at: str = ""            # "YYYY-MM-DD HH:mm[:ss]" 服务器时间,空=立即
    lead_seconds: float = 0.02
    max_attempts: int = 120
    full_retry: bool = False
    cadence: float = 1.02         # 稳态流水线发包节拍(秒)


@app.post("/api/task/start")
def task_start(t: TaskStart):
    global current_task
    with task_lock:
        if current_task and current_task.state in ("waiting", "running"):
            return JSONResponse({"ok": False, "msg": "已有任务进行中,请先停止"}, status_code=400)
        if state["login"] != "logged_in":
            return JSONResponse({"ok": False, "msg": "尚未登录"}, status_code=400)
        if t.mode not in ("manual", "auto"):
            return JSONResponse({"ok": False, "msg": "mode 必须是 manual 或 auto"}, status_code=400)
        ts = server_now()
        if t.start_at:
            try:
                start_at = t.start_at.strip().replace("T", " ")
                if len(start_at) == 16:
                    start_at += ":00"
                ts = datetime.strptime(start_at, "%Y-%m-%d %H:%M:%S").timestamp()
            except ValueError:
                return JSONResponse({"ok": False, "msg": "时间格式应为 YYYY-MM-DD HH:mm 或 YYYY-MM-DD HH:mm:ss"}, status_code=400)
        current_task = Task(t.wid, t.title or t.wid, t.mode, ts,
                            t.lead_seconds, t.max_attempts, t.full_retry, t.cadence)
    return {"ok": True}


@app.post("/api/task/stop")
def task_stop():
    if current_task:
        current_task.stop_flag = True
        current_task.done_event.set()
    return {"ok": True}


@app.get("/api/task/status")
def task_status():
    if not current_task:
        return {"state": "none"}
    t = current_task
    return {
        "state": t.state,
        "title": t.title,
        "mode": t.mode,
        "cadence": t.cadence,
        "attempts": t.attempts,
        "valid_hits": t.valid_hits,
        "log": t.log[-80:],
        "captcha": t.captcha if (t.awaiting_input or t.state == "running") else None,
        "awaiting_input": t.awaiting_input,
        "result": t.result,
        "remaining": round(max(0.0, t.target_ts - server_now()), 1) if t.state == "waiting" else 0,
    }


class CaptchaIn(BaseModel):
    code: str


@app.post("/api/task/captcha")
def task_captcha(c: CaptchaIn):
    if current_task:
        current_task.submit_captcha(c.code)
        return {"ok": True}
    return JSONResponse({"ok": False, "msg": "无任务"}, status_code=400)


class TestIn(BaseModel):
    wid: str


@app.post("/api/test")
def test_flow(x: TestIn):
    """只测试 appiontCheck + vcode + 本地 OCR 识别,不提交预约"""
    try:
        check = api_post("hdyy/appiontCheck.do", {"wid": x.wid}).json()
    except Exception as e:
        return JSONResponse({"ok": False, "msg": f"appiontCheck 失败: {e}"}, status_code=500)
    try:
        v = api_post("hdyy/vcode.do?_=%d" % int(time.time() * 1000)).json()
    except Exception as e:
        return JSONResponse({"ok": False, "msg": f"vcode 失败: {e}"}, status_code=500)
    cap = v.get("result") or ""
    raw_b64 = cap.split(",", 1)[1] if cap.startswith("data:") else cap
    if cap and not cap.startswith("data:"):
        cap = "data:image/png;base64," + cap

    ocr = get_ocr()
    ocr_info = {"available": ocr is not None, "code": None, "valid": False, "error": None}
    if ocr is not None and raw_b64:
        try:
            code = recognize_digits(ocr, base64.b64decode(raw_b64))
            code = (code or "").strip().replace(" ", "")
            if code and re.fullmatch(r"\d{4,}", code):
                code = code[:4]
            ocr_info["code"] = code
            ocr_info["valid"] = bool(code and re.fullmatch(r"\d{4}", code))
        except Exception as e:
            ocr_info["error"] = str(e)

    return {"ok": True, "check": check, "captcha": cap, "ocr": ocr_info}


@app.get("/api/debug/chain")
def debug_chain():
    """用当前会话重跑一遍 门户→应用 会话建立链,返回逐步追踪"""
    if not any(c.name == "TGT" for c in session.cookies):
        return JSONResponse({"ok": False, "msg": "当前无 TGT(未登录或已重启丢失)"}, status_code=400)
    ok = _establish_app_session()
    try:
        lec = fetch_lectures()
        lec_res = {"ok": True, "count": len(lec)}
    except Exception as e:
        lec_res = {"ok": False, "error": str(e)[:200]}
    return {"ok": ok, "trace": state["login_trace"], "lectures": lec_res}


# 启动时恢复上次会话
if load_cookies():
    try:
        fetch_lectures()
        state["login"] = "logged_in"
        state["login_msg"] = "已从本地保存的会话恢复(无需重新登录)"
    except Exception:
        _harvest_trust_cookies(session.cookies)
        session.cookies.clear()
        try:
            COOKIE_FILE.unlink()
        except Exception:
            pass
        state["login"] = "none"
