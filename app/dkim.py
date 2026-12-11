# dkim.py

import os
import dns.resolver
import time
from models import SessionLocal, DKIMRecord, DKIMSelector, utcnow_naive
import re
import base64

# DNS resolver configuration.
# DKIM_DNS_SERVERS (comma-separated IPs) pins lookups to specific nameservers;
# when unset, dnspython uses the system resolver (/etc/resolv.conf). Pinning
# gives deterministic, redundant lookups and sidesteps flaky upstream paths
# (e.g. a router that intermittently times out on _domainkey queries).
DNS_TIMEOUT = float(os.environ.get("DKIM_DNS_TIMEOUT", "5"))
DNS_LIFETIME = float(os.environ.get("DKIM_DNS_LIFETIME", "10"))


def _resolver() -> dns.resolver.Resolver:
    r = dns.resolver.Resolver()
    servers = os.environ.get("DKIM_DNS_SERVERS", "").strip()
    if servers:
        r.nameservers = [s.strip() for s in servers.split(",") if s.strip()]
    r.timeout = DNS_TIMEOUT
    r.lifetime = DNS_LIFETIME
    return r


class DNSTransientError(Exception):
    """DNS lookup failed transiently (timeout, SERVFAIL, network). Distinct
    from NXDOMAIN/NoAnswer (record genuinely absent): callers skip the update
    on this so a blip never corrupts a healthy record into Changed/Missing."""

def get_key_length(txt_record: str) -> int | None:
    if not txt_record:
        return None
    # TXT string boundaries are NOT part of the key value (RFC 6376): a key
    # longer than the 255-char DNS string limit is split across TXT strings,
    # and dnspython's to_text() join leaves quote artifacts (" ") between the
    # chunks. Strip whitespace/quotes first so chunked keys reconstruct intact
    # — a char-class match alone truncates at the first artifact (NULL).
    cleaned = re.sub(r'[\s"\']', '', txt_record)
    # Grab everything after p= up to the next tag or end of record
    match = re.search(r'p=([A-Za-z0-9+/=]+)', cleaned)
    if not match:
        return None
    # Strip everything except base64 characters
    key_b64 = re.sub(r'[^A-Za-z0-9+/=]', '', match.group(1))
    if not key_b64:
        return None
    # Add padding (Python 3.13 b64decode is strict by default)
    padding_needed = (4 - len(key_b64) % 4) % 4
    key_b64_padded = key_b64 + '=' * padding_needed
    try:
        from cryptography.hazmat.primitives import serialization
        der_data = base64.b64decode(key_b64_padded)
        public_key = serialization.load_der_public_key(der_data)
        return public_key.key_size
    except Exception:
        return None

def fetch_txt(domain: str, selector: str) -> str | None:
    """Resolve selector._domainkey.domain (TXT).

    Returns the joined TXT value, or None when the record genuinely does not
    exist (NXDOMAIN / NoAnswer). Raises DNSTransientError on any other failure
    so the caller skips instead of overwriting a good record."""
    name = f"{selector}._domainkey.{domain}"
    try:
        answers = _resolver().resolve(name, "TXT")
        return "".join([txt.to_text().strip('"') for txt in answers])
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return None
    except Exception as exc:
        raise DNSTransientError(f"{name}: {type(exc).__name__}: {exc}") from exc

def compare_and_update():
    db = SessionLocal()
    skipped = 0
    try:
        # Load monitored selectors on-demand during function execution
        monitored = [
            {"domain": s.domain, "selector": s.selector}
            for s in db.query(DKIMSelector).all()
        ]

        for item in monitored:
            domain, selector = item["domain"], item["selector"]
            try:
                new_txt = fetch_txt(domain, selector)
            except DNSTransientError:
                # Transient resolver failure: leave the stored record exactly
                # as it was (no txt/changed/last_checked overwrite). Skip this
                # round; the run summary reports the count.
                skipped += 1
                continue

            # Calculate key length if we have a new TXT record
            key_length = get_key_length(new_txt) if new_txt else None

            rec = db.query(DKIMRecord).filter_by(domain=domain, selector=selector).first()
            if rec is None:
                rec = DKIMRecord(
                    domain=domain,
                    selector=selector,
                    txt=new_txt,
                    key_length=key_length,
                    last_checked=utcnow_naive(),
                    changed_at=utcnow_naive() if new_txt else None,
                    unchanged_for=0,
                    # A brand-new record is not a "change": changed=False so a
                    # freshly added healthy selector reads as OK, not Changed.
                    changed=False,
                )
                db.add(rec)
            else:
                rec.last_checked = utcnow_naive()
                if new_txt != rec.txt:
                    rec.changed = True
                    rec.changed_at = utcnow_naive()
                    rec.unchanged_for = 0
                    rec.txt = new_txt
                    rec.key_length = key_length
                else:
                    rec.changed = False
                    rec.unchanged_for = (
                        (rec.last_checked - rec.changed_at).days
                        if rec.changed_at
                        else 0
                    )
                    rec.key_length = key_length

            # Add a delay between lookups to prevent rate limiting/congestion
            time.sleep(1)

        db.commit()
        if skipped:
            print(f"compare_and_update: skipped {skipped} selector(s) due to "
                  f"transient DNS errors (records left unchanged)")
    finally:
        db.close()
