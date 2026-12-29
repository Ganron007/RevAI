"""IOC extraction: URLs, IPs, domains, emails, wallets, registry keys, paths.

All string hits are defanged before return (brackets around dots / colons) so
the output is safe to paste into reports and detections.
"""

from __future__ import annotations

import re

# Control characters are excluded from the open-ended class: a "URL" pulled
# from binary data must not absorb NUL-separated fragments (run 36: a malformed
# URL row carried literal NUL bytes through iocs.json -> the row manifests ->
# the published reports; RC-47).
_URL_RE = re.compile(
    r"(?i)\b(?:https?|ftp)://[^\s\x00-\x1f\x7f\"'<>()\[\]{}\\]+"
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
_BTC_RE = re.compile(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b")
_ETH_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
#: A registry path is an ATOMIC indicator: it ends where the next COMPLETE
#: path begins, and a space continues it only for the path's own
#: space-bearing segments (`...\Windows NT\CurrentVersion\...`).
#:
#: The class below admits a space for exactly that reason, so both halves of
#: the rule have to be enforced explicitly -- the same two guards
#: `_EVIDENCE_REGKEY_RE` (report_quality) has carried since 2026-10-03 and
#: that `_CLAIM_REGKEY_RE` gained in RC-88:
#:
#:   * `(?!ROOT\\)` -- a space followed by a new hive is a SECOND path, not a
#:     continuation. Without it, "...\Lcss\Type, HKLM\...\Lcss\Start" was one
#:     "key": no evidence row contains it, so the report that rendered it
#:     failed its own unverified-IoC gate on two indicators that were both
#:     observed (S2 re-run 10, `master_v2:report:unverified_iocs:1`).
#:   * `(?=\s*\\)` -- a space-bearing segment must be followed by another
#:     separator, so trailing prose ("...\Run was created") is not part of
#:     the key. A key whose FINAL segment contains a space is truncated at
#:     that space; that is the same trade the evidence-side extractor makes,
#:     and under-citing a key is recoverable while a prose-bearing key is
#:     published as an indicator.
_REGKEY_ROOT_START = r"(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU)"
_REGKEY_RE = re.compile(
    r"(?i)\b(?:" + _REGKEY_ROOT_START + r")"
    r"(?:\\[A-Za-z0-9_.\\-]+"
    r"(?:[ \t]+(?!" + _REGKEY_ROOT_START + r"\\)[A-Za-z0-9_.-]+(?=\s*\\))*)+"
)
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b", re.I)


#: C0 control characters (except the markdown-significant \t) and DEL never
#: belong in an indicator. Belt-and-braces on top of the regex classes: a value
#: that reaches extraction through a different path is still clean.
_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")

#: Loopback hosts are infrastructure, never indicators (RC-50b, run 36: a
#: malformed `http://localhost:` URL extracted from binary data was cited as
#: an indicator and contradicted three times by the reviewer).
_LOOPBACK_HOST_RE = re.compile(
    r"(?i)^https?://(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)(?:[:/]|$)")


def _strip_control_chars(value: str) -> str:
    return _CTRL_RE.sub("", value)


def _defang_url(url: str) -> str:
    return url.replace(".", "[.]").replace("://", "[:]//")


def _defang_domain(domain: str) -> str:
    return domain.replace(".", "[.]")


def _defang_ip(ip: str) -> str:
    return ip.replace(".", "[.]")


def _defang_email(email: str) -> str:
    return email.replace("@", "[@]").replace(".", "[.]")


def _valid_ip(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        nums = [int(p) for p in parts]
    except ValueError:
        return False
    if not all(0 <= n <= 255 for n in nums):
        return False
    # Reject obvious PE/manifest version quads (e.g. 6.0.0.0, 1.0.0.0, 5.1.0.0, 0.x.x.x).
    if nums[0] == 0 or (nums[2] == 0 and nums[3] == 0 and nums[0] <= 12):
        return False
    return True


def _strip_asn1_url_tail(url: str) -> str:
    # Strip trailing ASN.1 DER tag/length artifacts appended to cert URLs
    # (e.g. http://whale.naver.com0, http://ocsp.digicert.com0A).
    return re.sub(r"(?i)(\.(?:com|net|org|edu|gov|io|co|kr|jp|de|ru|uk|info|biz|technology|tech))0[A-Za-z]?$", r"\1", url)


_GENERIC_DOMAINS = frozenset({
    "example.com", "microsoft.com", "windows.com", "google.com", "curl.haxx.se",
    "digicert.com", "sectigo.com", "globalsign.com", "verisign.com", "letsencrypt.org",
    "ecs.office.com", "g.live.com", "clients.config.office.net",
    "slscr.update.microsoft.com", "ctldl.windowsupdate.com", "dns.msftncsi.com",
    "schemas.microsoft.com", "www.w3.org", "w3.org",
    "gnu.org", "www.gnu.org", "wiki.xiph.org", "xiph.org",
    "translationproject.org", "ns.adobe.com", "purl.org", "www.purl.org",
    "openssl.org", "www.openssl.org", "crates.io", "github.com",
    "iec.ch", "www.iec.ch",
})
_NOISE_DOMAIN_SUFFIXES = (
    ".digicert.com", ".sectigo.com", ".globalsign.com", ".verisign.com",
    ".letsencrypt.org", ".lencr.org", ".in-addr.arpa", ".ip6.arpa", ".local",
    ".w3.org", ".gnu.org", ".xiph.org", ".adobe.com", ".crates.io", ".iec.ch",
    ".inl", ".cpp", ".hpp", ".pdb", ".obj", ".lib", ".rc",
)
_COMMON_EMAIL_TLDS = frozenset({
    "com", "net", "org", "edu", "gov", "io", "co", "kr", "jp", "de", "ru", "cn",
    "uk", "fr", "info", "biz", "top", "cc", "us", "ca", "au", "ch", "nl", "se",
    "pl", "br", "in", "it", "es", "me", "tv", "dev", "app", "xyz", "tech",
    "online", "site", "store", "pro", "ai", "su",
})


def _valid_email_ioc(email: str) -> bool:
    """Reject mangled binary identifiers masquerading as email addresses."""
    e = (email or "").strip().lower()
    if not e or e in _GENERIC_EMAILS or "@" not in e:
        return False
    local, _, domain = e.partition("@")
    if not local or not domain or "@" in domain:
        return False
    if len(local) < 2 or len(local) > 64 or len(domain) > 253:
        return False
    if local.startswith(".") or local.endswith(".") or ".." in local:
        return False
    if "_" in domain or ".." in domain:
        return False
    labels = domain.split(".")
    if len(labels) < 2 or any(not lbl for lbl in labels):
        return False
    # Reject domains whose leftmost label starts with a digit followed by alpha junk like "1net"
    # only if the TLD isn't a real common TLD (also catches ".strrict" typos).
    if labels[-1] not in _COMMON_EMAIL_TLDS:
        return False
    if _is_noise_domain(domain):
        return False
    return True


def _is_noise_domain(host: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    return (
        not h
        or h in _GENERIC_DOMAINS
        or h.startswith(("ocsp.", "crl."))
        or h.endswith(_NOISE_DOMAIN_SUFFIXES)
    )
_GENERIC_EMAILS = frozenset({"ftp@example.com"})
_GENERIC_REG_EXACT = frozenset({
    "software\\classes",
    "system\\currentcontrolset\\control\\session manager",
})


def _url_host_lower(url: str) -> str:
    return url.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].strip().lower()


_REPLACEMENT_CHAR = "\ufffd"


def _is_binary_noise(text: str, start: int, end: int) -> bool:
    """True for a regex hit that is raw-byte coincidence, not a text string.

    `extract_iocs` decodes the WHOLE binary as UTF-8 with errors="replace".
    A short ASCII run embedded in encrypted/compressed bytes (e.g.
    b"\\xf0V.iO\\xbc") satisfies the domain regex even though no tool ever saw
    the token as a string. The surrounding non-text bytes decode to U+FFFD,
    so a match containing or bordered by one is binary noise, not an indicator.
    """
    if _REPLACEMENT_CHAR in text[start:end]:
        return True
    if start > 0 and text[start - 1] == _REPLACEMENT_CHAR:
        return True
    if end < len(text) and text[end] == _REPLACEMENT_CHAR:
        return True
    return False


def _drop_truncated_entries(values: list[str]) -> list[str]:
    """Drop a shorter literal that is a strict prefix of a longer one.

    A packed stub can split a URL (`http://host/techno` + 0xFF bytes +
    `logy/upload`); the binary scan then reports a truncated prefix next to
    the complete literal recovered from the unpacked payload. Publish only the
    complete form, never both.
    """
    return [v for v in values if not any(w != v and w.startswith(v) for w in values)]


def extract_iocs(data: bytes) -> dict[str, list[str]]:
    try:
        text = data.decode("utf-8", errors="replace")
    except Exception:
        text = ""
    iocs: dict[str, list[str]] = {"urls": [], "ips": [], "domains": [],
                                  "emails": [], "wallets_btc": [],
                                  "wallets_eth": [], "registry_keys": []}
    seen: dict[str, set[str]] = {k: set() for k in iocs}

    for u in _URL_RE.findall(text):
        if _REPLACEMENT_CHAR in u:
            continue
        u_clean = _strip_asn1_url_tail(_strip_control_chars(u.strip(".,;")))
        if _LOOPBACK_HOST_RE.match(u_clean):
            continue
        _uhost = _url_host_lower(u_clean)
        if _uhost in ("example.com", "www.example.com", "curl.haxx.se") or _is_noise_domain(_uhost):
            continue
        d = _defang_url(u_clean)
        if d not in seen["urls"]:
            seen["urls"].add(d)
            iocs["urls"].append(d)
    iocs["urls"] = _drop_truncated_entries(iocs["urls"])
    url_host_spans = []
    for _um in _URL_RE.finditer(text):
        _u = _um.group(0)
        _host_at = _u.find("://")
        if _host_at >= 0:
            _host_start = _host_at + 3
            _host_end = _u.find("/", _host_start)
            if _host_end < 0:
                _host_end = len(_u)
            url_host_spans.append((_um.start() + _host_start,
                                   _um.start() + _host_end))

    def _valid_bare_ioc_ip(ip: str) -> bool:
        if not _valid_ip(ip):
            return False
        parts = ip.split(".")
        nums = [int(p) for p in parts]
        if nums[0] in (10, 127) or (
                nums[0] == 192 and nums[1] == 168) or (
                nums[0] == 172 and 16 <= nums[1] <= 31) or (
                nums[0] == 169 and nums[1] == 254) or (
                nums[0] >= 224) or (
                nums[2] == 0 and nums[3] == 0 and nums[0] <= 12):
            return False
        # Version-like sequence (1.2.3.4), likely a manifest/PE version quad.
        if len(set(nums)) == 4 and nums == sorted(nums) and max(nums) <= 20:
            return False
        return True

    for _im in _IPV4_RE.finditer(text):
        ip = _im.group(0)
        in_url_host = any(s <= _im.start() and _im.end() <= e
                          for s, e in url_host_spans)
        ok = _valid_ip(ip) if in_url_host else _valid_bare_ioc_ip(ip)
        if ok and not ip.startswith("0."):
            d = _defang_ip(_strip_control_chars(ip))
            if d not in seen["ips"]:
                seen["ips"].add(d)
                iocs["ips"].append(d)
    for e in _EMAIL_RE.findall(text):
        e_clean = _strip_control_chars(e)
        if not _valid_email_ioc(e_clean):
            continue
        d = _defang_email(e_clean)
        if d not in seen["emails"]:
            seen["emails"].add(d)
            iocs["emails"].append(d)
    for b in _BTC_RE.findall(text):
        b = _strip_control_chars(b)
        if b not in seen["wallets_btc"]:
            seen["wallets_btc"].add(b)
            iocs["wallets_btc"].append(b)
    for e in _ETH_RE.findall(text):
        e = _strip_control_chars(e)
        if e not in seen["wallets_eth"]:
            seen["wallets_eth"].add(e)
            iocs["wallets_eth"].append(e)
    for r in _REGKEY_RE.findall(text):
        r = _strip_control_chars(r).strip(" \t,;")
        if not r or r.lower() in _GENERIC_REG_EXACT or r in seen["registry_keys"]:
            continue
        seen["registry_keys"].add(r)
        iocs["registry_keys"].append(r)
    for match in _DOMAIN_RE.finditer(text):
        if _is_binary_noise(text, match.start(), match.end()):
            continue
        d = match.group(0)
        low = d.lower()
        if _is_noise_domain(low):
            continue
        if not low.endswith((".com", ".net", ".org", ".io", ".ru", ".cn", ".xyz",
                             ".info", ".biz", ".top", ".cc", ".us", ".de", ".uk",
                             ".technology", ".tech", ".online", ".site", ".store")):
            continue
        if low in seen["domains"]:
            continue
        seen["domains"].add(low)
        iocs["domains"].append(_defang_domain(low))
    iocs["domains"] = _drop_truncated_entries(iocs["domains"])
    return iocs
