"""Offline-only deployment simulation.

An independently configured trusted harness provides policy, context, keys, time,
and existing state. This adapter does not execute the artifact or call cloud APIs.
A SQLite effect row is the entire simulated deployment.
"""
import base64
import hashlib
import os
import sqlite3
from contextlib import closing
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from guard import (_validate, canonical, decode_wire, digest, exact, integer,
                   matches, permit_id_ok, policy_ok, string, HEX64)

APP_ID = 0x44414732
RECEIPT_DOMAIN = b"OPTIMUS-DAG-LAB-v2:simulated-deployment\0"
RECEIPT_FIELDS = frozenset(("type","permit_id","request_sha256","artifact_sha256",
                           "destination","principal","epoch","committed_at","receipt_key_sha256"))
MAX_ARTIFACT = 1024 * 1024

def deny(reason):
    return {"decision":"DENY","reason":reason}

def initialize(path):
    """Trusted admin only, never called by admission or recovery."""
    path=Path(path)
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    os.close(fd)
    with closing(sqlite3.connect(path)) as db:
        db.executescript(f"""
        BEGIN IMMEDIATE;
        PRAGMA application_id={APP_ID};
        PRAGMA user_version=2;
        CREATE TABLE consumed(permit_id TEXT PRIMARY KEY NOT NULL, artifact TEXT NOT NULL, consumed_at INTEGER NOT NULL);
        CREATE TABLE revoked(kind TEXT NOT NULL CHECK(kind IN ('permit','key')),value TEXT NOT NULL,PRIMARY KEY(kind,value));
        CREATE TABLE effects(permit_id TEXT PRIMARY KEY NOT NULL REFERENCES consumed(permit_id),
                             request_sha256 TEXT NOT NULL, destination TEXT NOT NULL,
                             principal TEXT NOT NULL, receipt TEXT NOT NULL);
        COMMIT;
        """)

def fingerprint(artifact,attestation,permit):
    """Fingerprint exact wire values with domain separation and length prefixes."""
    if type(artifact) is not bytes or type(attestation) is not bytes or type(permit) is not bytes:
        raise ValueError("invalid wire inputs")
    if len(artifact)>MAX_ARTIFACT or not 1<=len(attestation)<=16384 or not 1<=len(permit)<=16384:
        raise ValueError("input bounds")
    h=hashlib.sha256(b"OPTIMUS-DAG-LAB-v2:request\0")
    for part in (artifact,attestation,permit):
        h.update(len(part).to_bytes(8,"big"))
        h.update(part)
    return h.hexdigest()

def verify_receipt(receipt,key):
    if not isinstance(key,Ed25519PublicKey) or not exact(receipt,{"body","signature"}):
        return False
    b=receipt["body"]
    if (not exact(b,RECEIPT_FIELDS) or b["type"]!="simulated-deployment-v2" or
        not permit_id_ok(b["permit_id"]) or
        not all(matches(HEX64,b[k]) for k in ("request_sha256","artifact_sha256","receipt_key_sha256")) or
        not all(string(b[k]) for k in ("destination","principal")) or
        not integer(b["epoch"]) or b["epoch"]<=0 or not integer(b["committed_at"]) or
        b["receipt_key_sha256"]!=digest(key.public_bytes_raw())):
        return False
    try:
        if type(receipt["signature"]) is not str or len(receipt["signature"])!=88:
            return False
        sig=base64.b64decode(receipt["signature"],validate=True)
        if len(sig)!=64 or base64.b64encode(sig).decode("ascii")!=receipt["signature"]:
            return False
        key.verify(sig,RECEIPT_DOMAIN+canonical(b))
        return True
    except (InvalidSignature,ValueError,TypeError,UnicodeError):
        return False

class Service:
    def __init__(self, *, state_path, policy, receipt_key, clock):
        self._state_path=Path(state_path)
        self._policy=dict(policy) if type(policy) is dict else policy
        self._receipt_key=receipt_key
        self._clock=clock

    def _ready(self):
        if not policy_ok(self._policy) or not isinstance(self._receipt_key,Ed25519PrivateKey) or not callable(self._clock):
            return False
        key=self._receipt_key.public_key().public_bytes_raw()
        return all(key!=self._policy[k].public_bytes_raw() for k in ("builder_key","authority_key"))

    def _open(self, *, read_only=False):
        mode="ro" if read_only else "rw"
        db=sqlite3.connect(self._state_path.resolve().as_uri()+"?mode="+mode,uri=True,timeout=5,isolation_level=None)
        try:
            db.execute("PRAGMA foreign_keys=ON")
            if db.execute("PRAGMA application_id").fetchone()[0]!=APP_ID or db.execute("PRAGMA user_version").fetchone()[0]!=2:
                raise ValueError("incorrect state schema version")
            return db
        except Exception:
            db.close()
            raise

    def _context(self,context):
        return (exact(context,{"destination","deployer"}) and
                all(string(v) for v in context.values()) and
                context["destination"]==self._policy["destination"] and
                context["deployer"]==self._policy["deployer"])

    def deploy(self, *, artifact, attestation, permit, context):
        if not self._ready():
            return deny("INVALID_SERVICE_CONFIGURATION")
        if not self._context(context):
            return deny("UNAUTHENTICATED_CONTEXT")
        try:
            req=fingerprint(artifact,attestation,permit)
        except (ValueError,TypeError):
            return deny("INVALID_WIRE")
        att,per=decode_wire(attestation),decode_wire(permit)
        try:
            with closing(self._open()) as db:
                db.execute("BEGIN IMMEDIATE")
                # Clock, revocation, consumption and simulated effect are checked
                # after lock acquisition, within one transaction.
                now=self._clock()
                reason=_validate(artifact,att,per,context,now,self._policy)
                if reason is not None:
                    db.rollback(); return deny(reason)
                p=per["body"]; pid=p["permit_id"]; art=digest(artifact)
                revoked=db.execute("SELECT 1 FROM revoked WHERE (kind='permit' AND value=?) OR (kind='key' AND value IN (?,?))",
                                   (pid,self._policy["builder_id"],self._policy["authority_id"])).fetchone()
                if revoked:
                    db.rollback(); return deny("REVOKED")
                if db.execute("SELECT 1 FROM consumed WHERE permit_id=?",(pid,)).fetchone():
                    db.rollback(); return deny("REPLAY")
                body={"type":"simulated-deployment-v2","permit_id":pid,
                      "request_sha256":req,"artifact_sha256":art,"destination":context["destination"],
                      "principal":context["deployer"],"epoch":p["epoch"],"committed_at":now,
                      "receipt_key_sha256":digest(self._receipt_key.public_key().public_bytes_raw())}
                receipt={"body":body,"signature":base64.b64encode(self._receipt_key.sign(RECEIPT_DOMAIN+canonical(body))).decode("ascii")}
                db.execute("INSERT INTO consumed VALUES(?,?,?)",(pid,art,now))
                db.execute("INSERT INTO effects VALUES(?,?,?,?,?)",(pid,req,context["destination"],context["deployer"],canonical(receipt).decode("ascii")))
                db.commit()
                return {"decision":"SIMULATED_DEPLOYED","reason":"AUTHORIZED_ONCE","receipt":receipt}
        except Exception:
            # sqlite close rolls back any still-open transaction. Caller must
            # recover, not retry an uncertain external side effect.
            return deny("STATE_OR_SERVICE_UNAVAILABLE")

    def recover(self, *, permit_id, request_hash, context):
        """Read committed prior receipt, never consume or deploy."""
        if not self._ready() or not self._context(context):
            return deny("INVALID_SERVICE_OR_CONTEXT")
        if not permit_id_ok(permit_id) or not matches(HEX64,request_hash):
            return deny("INVALID_RECOVERY_REQUEST")
        try:
            with closing(self._open(read_only=True)) as db:
                row=db.execute("""SELECT e.request_sha256,e.destination,e.principal,e.receipt,c.artifact,c.consumed_at
                    FROM effects e JOIN consumed c ON c.permit_id=e.permit_id WHERE e.permit_id=?""",(permit_id,)).fetchone()
            if row is None or row[:3]!=(request_hash,context["destination"],context["deployer"]):
                return deny("RECEIPT_NOT_FOUND_OR_MISMATCH")
            receipt=decode_wire(row[3].encode("ascii"))
            if not verify_receipt(receipt,self._receipt_key.public_key()):
                return deny("RECEIPT_INVALID")
            body=receipt["body"]
            if (body["permit_id"],body["request_sha256"],body["destination"],body["principal"],body["artifact_sha256"],body["committed_at"])!=(permit_id,*row[:3],row[4],row[5]):
                return deny("RECEIPT_MISMATCH")
            return {"decision":"RECOVERED","reason":"PRIOR_COMMITTED_RECEIPT","receipt":receipt}
        except Exception:
            return deny("STATE_OR_SERVICE_UNAVAILABLE")
