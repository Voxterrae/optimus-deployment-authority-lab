"""Offline-only deployment admission reference.
Trust roots, caller identity, clock and state are authoritative inputs, NOT request fields.
No deployment or external network operation is implemented.
"""
import base64
import hashlib
import hmac
import json
import re
import sqlite3
import uuid
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ATTESTATION_FIELDS=frozenset(("type","artifact_sha256","repository_id","revision","builder_id"))
PERMIT_FIELDS=frozenset(("type","permit_id","artifact_sha256","attestation_sha256","epoch","destination","deployer","issued_at","expires_at"))
ENVELOPE_FIELDS=frozenset(("body","key_id","signature"))
POLICY_FIELDS=frozenset(("repository_id","revisions","builder_id","builder_key","authority_id","authority_key","epoch","destination","deployer","max_ttl"))
HEX64=re.compile(r"[0-9a-f]{64}")
REVISION=re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")

def answer(reason, allow=False):
    return {"decision":"ALLOW" if allow else "DENY","reason":reason}

def canonical(record):
    # Fixed scalar schema: ASCII-escaped UTF-8 bytes, no floats.
    # This profile is not a claim of RFC 8785 interoperability.
    return json.dumps(record,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")

def digest(value):
    return hashlib.sha256(value).hexdigest()

def string(value):
    return type(value) is str and 0 < len(value) <= 512 and all(ord(c)>=32 and ord(c)!=127 for c in value)

def integer(value):
    return type(value) is int and 0 <= value <= (1<<63)-1

def matches(pattern, value):
    return type(value) is str and bool(pattern.fullmatch(value))

def exact(obj, expected):
    return type(obj) is dict and obj.keys()==expected

def same(a,b):
    return hmac.compare_digest(a.encode("utf-8"),b.encode("utf-8"))

def permit_id_ok(value):
    if not string(value):
        return False
    try:
        v=uuid.UUID(value)
        return v.version==4 and str(v)==value
    except (ValueError,TypeError):
        return False

def policy_ok(p):
    if not exact(p,POLICY_FIELDS):
        return False
    if not all(string(p[k]) for k in ("repository_id","builder_id","authority_id","destination","deployer")):
        return False
    if p["builder_id"]==p["authority_id"] or not all(isinstance(p[k],Ed25519PublicKey) for k in ("builder_key","authority_key")):
        return False
    if p["builder_key"].public_bytes_raw()==p["authority_key"].public_bytes_raw():
        return False
    return (type(p["revisions"]) is frozenset and bool(p["revisions"]) and
            all(matches(REVISION,x) for x in p["revisions"]) and integer(p["epoch"]) and p["epoch"]>0
            and integer(p["max_ttl"]) and 0<p["max_ttl"]<=3600)

def envelope_ok(env):
    return exact(env,ENVELOPE_FIELDS) and type(env["body"]) is dict and string(env["key_id"]) and type(env["signature"]) is str and len(env["signature"])<=128

def attestation_ok(b):
    return (exact(b,ATTESTATION_FIELDS) and b["type"]=="build-attestation-v1"
            and matches(HEX64,b["artifact_sha256"]) and matches(REVISION,b["revision"])
            and string(b["repository_id"]) and string(b["builder_id"]))

def permit_ok(b):
    return (exact(b,PERMIT_FIELDS) and b["type"]=="deployment-permit-v1"
            and matches(HEX64,b["artifact_sha256"]) and matches(HEX64,b["attestation_sha256"])
            and permit_id_ok(b["permit_id"]) and integer(b["epoch"])
            and integer(b["issued_at"]) and integer(b["expires_at"])
            and string(b["destination"]) and string(b["deployer"]))

def verify(kind, env, key):
    try:
        encoded=env["signature"]
        sig=base64.b64decode(encoded,validate=True)
        if len(sig)!=64 or base64.b64encode(sig).decode("ascii")!=encoded:
            return False
        key.verify(sig,("OPTIMUS-DAG-LAB-v1:"+kind+"\0").encode()+canonical(env["body"]))
        return True
    except (InvalidSignature,ValueError,TypeError,UnicodeError):
        return False

def consume(state_path, permit_id, artifact_hash, now, policy):
    """The state must be initialized and owned by the independent admission service."""
    db=None
    try:
        path=Path(state_path).resolve()
        db=sqlite3.connect(path.as_uri()+"?mode=rw",uri=True,timeout=5,isolation_level=None)
        if db.execute("PRAGMA application_id").fetchone()[0]!=0 or db.execute("PRAGMA user_version").fetchone()[0]!=0:
            return answer("STATE_UNAVAILABLE")
        db.execute("BEGIN IMMEDIATE")
        row=db.execute("SELECT 1 FROM revoked WHERE (kind='permit' AND value=?) OR (kind='key' AND value IN (?,?))",
                       (permit_id,policy["builder_id"],policy["authority_id"])).fetchone()
        if row:
            db.execute("ROLLBACK")
            return answer("REVOKED")
        try:
            db.execute("INSERT INTO consumed (permit_id,artifact,consumed_at) VALUES(?,?,?)",(permit_id,artifact_hash,now))
        except sqlite3.IntegrityError:
            db.execute("ROLLBACK")
            return answer("REPLAY")
        db.execute("COMMIT")
        return answer("AUTHORIZED_ONCE",True)
    except (sqlite3.Error,OSError,ValueError,TypeError):
        if db is not None and db.in_transaction:
            db.rollback()
        return answer("STATE_UNAVAILABLE")
    finally:
        if db is not None:
            db.close()

def _validate(artifact,attestation,permit,context,now,policy):
    """Internal validation only. None means valid, never an authorization or deployment."""
    if not policy_ok(policy):
        return "INVALID_POLICY"
    if type(artifact) is not bytes:
        return "INVALID_ARTIFACT"
    if not exact(context,{"destination","deployer"}) or not all(string(v) for v in context.values()):
        return "INVALID_CONTEXT"
    if not envelope_ok(attestation) or not envelope_ok(permit):
        return "INVALID_ENVELOPE"
    a,p=attestation["body"],permit["body"]
    if not attestation_ok(a) or not permit_ok(p):
        return "INVALID_SCHEMA"
    if attestation["key_id"]!=policy["builder_id"] or permit["key_id"]!=policy["authority_id"] or a["builder_id"]!=policy["builder_id"]:
        return "UNTRUSTED_SIGNER"
    if not verify("attestation",attestation,policy["builder_key"]):
        return "INVALID_BUILD_SIGNATURE"
    if not verify("permit",permit,policy["authority_key"]):
        return "INVALID_PERMIT_SIGNATURE"
    computed=digest(artifact)
    if not same(a["artifact_sha256"],computed) or not same(p["artifact_sha256"],computed):
        return "ARTIFACT_MISMATCH"
    if not same(p["attestation_sha256"],digest(canonical(attestation))):
        return "ATTESTATION_MISMATCH"
    if a["repository_id"]!=policy["repository_id"]:
        return "SOURCE_MISMATCH"
    if a["revision"] not in policy["revisions"]:
        return "REVISION_MISMATCH"
    if p["epoch"]!=policy["epoch"]:
        return "POLICY_MISMATCH"
    if not (p["destination"]==context["destination"]==policy["destination"]):
        return "DESTINATION_MISMATCH"
    if not (p["deployer"]==context["deployer"]==policy["deployer"]):
        return "DEPLOYER_MISMATCH"
    if not integer(now) or not p["issued_at"]<=now<p["expires_at"] or not 0<p["expires_at"]-p["issued_at"]<=policy["max_ttl"]:
        return "TIME_INVALID"
    return None


def check(artifact,attestation,permit,context,now,policy,state_path):
    """0.1 admission-only API, preserved. Adapter uses _validate inside its own transaction."""
    reason=_validate(artifact,attestation,permit,context,now,policy)
    if reason is not None:
        return answer(reason)
    return consume(state_path,permit["body"]["permit_id"],digest(artifact),now,policy)

def decode_wire(raw):
    """Parse bounded wire input before check; reject duplicate keys and ambiguous numeric forms."""
    if type(raw) is not bytes or not 1<=len(raw)<=16384:
        return None
    def pairs(items):
        result={}
        for k,v in items:
            if k in result:
                raise ValueError("duplicate key")
            result[k]=v
        return result
    def reject_numeric(_):
        raise ValueError("noninteger value")
    try:
        obj=json.loads(raw.decode("utf-8"),object_pairs_hook=pairs,parse_constant=reject_numeric,parse_float=reject_numeric)
        return obj if type(obj) is dict else None
    except (ValueError,TypeError,UnicodeError,RecursionError):
        return None

def check_wire(artifact,attestation_bytes,permit_bytes,context,now,policy,state_path):
    return check(artifact,decode_wire(attestation_bytes),decode_wire(permit_bytes),
                 context,now,policy,state_path)
