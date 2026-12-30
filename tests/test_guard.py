import base64, copy, hashlib, json, sqlite3, tempfile, unittest, uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from guard import check, check_wire

def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
def digest(x):
    return hashlib.sha256(x).hexdigest()
def envelope(kind, body, key, key_id):
    message = ("OPTIMUS-DAG-LAB-v1:" + kind + "\0").encode() + canonical(body)
    return {"body":body, "key_id":key_id,
            "signature":base64.b64encode(key.sign(message)).decode("ascii")}
def init_state(path):
    with sqlite3.connect(path) as db:
        db.executescript("CREATE TABLE consumed(permit_id TEXT PRIMARY KEY, artifact TEXT NOT NULL, consumed_at INTEGER NOT NULL); CREATE TABLE revoked(kind TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY(kind,value));")
class GuardTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state=Path(self.temp.name)/"authority.sqlite"
        init_state(self.state)
        self.b=Ed25519PrivateKey.generate()
        self.a=Ed25519PrivateKey.generate()
        self.other=Ed25519PrivateKey.generate()
        self.artifact=b"synthetic release bytes"
        self.now=1798659000
        self.ctx={"destination":"lab-project/production", "deployer":"trusted-ci"}
        self.policy={"repository_id":"repo:synthetic:314",
            "revisions":frozenset({"a"*40}), "builder_id":"builder-01",
            "builder_key":self.b.public_key(), "authority_id":"authority-01",
            "authority_key":self.a.public_key(), "epoch":1,
            "destination":"lab-project/production","deployer":"trusted-ci","max_ttl":300}
        self.body={"type":"build-attestation-v1","artifact_sha256":digest(self.artifact),
            "repository_id":self.policy["repository_id"],"revision":"a"*40,"builder_id":"builder-01"}
        self.att=envelope("attestation", self.body, self.b, "builder-01")
        self.pbody={"type":"deployment-permit-v1","permit_id":str(uuid.uuid4()),
            "artifact_sha256":digest(self.artifact),"attestation_sha256":digest(canonical(self.att)),
            "epoch":1,"destination":self.ctx["destination"],"deployer":self.ctx["deployer"],
            "issued_at":self.now-10,"expires_at":self.now+100}
        self.permit=envelope("permit",self.pbody,self.a,"authority-01")
    def run_gate(self, **kw):
        args={"artifact":self.artifact,"attestation":self.att,"permit":self.permit,
              "context":self.ctx,"now":self.now,"policy":self.policy,"state_path":self.state}
        args.update(kw)
        return check(**args)
    def deny(self, expected, **kw):
        result=self.run_gate(**kw)
        self.assertEqual(result["decision"],"DENY",result)
        self.assertEqual(result["reason"],expected,result)
    def resign_permit(self, **changes):
        return envelope("permit",{**self.pbody,**changes},self.a,"authority-01")
    def resign_att(self, **changes):
        att=envelope("attestation",{**self.body,**changes},self.b,"builder-01")
        permit=self.resign_permit(attestation_sha256=digest(canonical(att)))
        return att,permit
    def test_01_authorized_release(self):
        self.assertEqual(self.run_gate(),{"decision":"ALLOW","reason":"AUTHORIZED_ONCE"})
    def test_02_copied_artifact_no_permit(self):
        self.deny("INVALID_ENVELOPE",permit=None)
    def test_03_signature_from_untrusted_authority(self):
        self.deny("INVALID_PERMIT_SIGNATURE",permit=envelope("permit",self.pbody,self.other,"authority-01"))
    def test_04_unknown_authority_id(self):
        self.deny("UNTRUSTED_SIGNER",permit=envelope("permit",self.pbody,self.other,"impostor"))
    def test_05_artifact_modified(self):
        self.deny("ARTIFACT_MISMATCH",artifact=self.artifact+b"!")
    def test_06_permit_destination_tampered(self):
        p=copy.deepcopy(self.permit);p["body"]["destination"]="attacker-cloud"
        self.deny("INVALID_PERMIT_SIGNATURE",permit=p)
    def test_07_valid_permit_wrong_target(self):
        self.deny("DESTINATION_MISMATCH",context={**self.ctx,"destination":"other-project/production"})
    def test_08_wrong_deployer(self):
        self.deny("DEPLOYER_MISMATCH",context={**self.ctx,"deployer":"untrusted-fork"})
    def test_09_fork_source_even_signed_by_builder(self):
        att,p=self.resign_att(repository_id="repo:copy:999")
        self.deny("SOURCE_MISMATCH",attestation=att,permit=p)
    def test_10_unapproved_revision(self):
        att,p=self.resign_att(revision="b"*40)
        self.deny("REVISION_MISMATCH",attestation=att,permit=p)
    def test_11_forged_build_signature(self):
        att=envelope("attestation",self.body,self.other,"builder-01")
        p=self.resign_permit(attestation_sha256=digest(canonical(att)))
        self.deny("INVALID_BUILD_SIGNATURE",attestation=att,permit=p)
    def test_12_permit_bound_to_other_attestation(self):
        self.deny("ATTESTATION_MISMATCH",permit=self.resign_permit(attestation_sha256="0"*64))
    def test_13_permit_bound_to_other_artifact(self):
        self.deny("ARTIFACT_MISMATCH",permit=self.resign_permit(artifact_sha256="0"*64))
    def test_14_expired_at_boundary(self):
        self.deny("TIME_INVALID",now=self.pbody["expires_at"])
    def test_15_not_yet_valid(self):
        self.deny("TIME_INVALID",permit=self.resign_permit(issued_at=self.now+1))
    def test_16_ttl_excessive(self):
        self.deny("TIME_INVALID",permit=self.resign_permit(expires_at=self.now+1000))
    def test_17_old_policy_epoch(self):
        self.deny("POLICY_MISMATCH",permit=self.resign_permit(epoch=0))
    def test_18_replay_same_permit(self):
        self.assertEqual(self.run_gate()["decision"],"ALLOW")
        self.deny("REPLAY")
    def test_19_atomic_concurrent_replay(self):
        with ThreadPoolExecutor(max_workers=2) as ex:
            results=list(ex.map(lambda _:self.run_gate(),range(2)))
        self.assertEqual(sorted(x["reason"] for x in results),["AUTHORIZED_ONCE","REPLAY"])
    def test_20_revoked_permit(self):
        with sqlite3.connect(self.state) as db:
            db.execute("INSERT INTO revoked VALUES(?,?)",("permit",self.pbody["permit_id"]))
        self.deny("REVOKED")
    def test_21_revoked_authority(self):
        with sqlite3.connect(self.state) as db:
            db.execute("INSERT INTO revoked VALUES(?,?)",("key","authority-01"))
        self.deny("REVOKED")
    def test_22_revoked_builder(self):
        with sqlite3.connect(self.state) as db:
            db.execute("INSERT INTO revoked VALUES(?,?)",("key","builder-01"))
        self.deny("REVOKED")
    def test_23_missing_state_fail_closed(self):
        self.deny("STATE_UNAVAILABLE",state_path=self.state.with_name("absent"))
    def test_24_extra_field_rejected(self):
        self.deny("INVALID_SCHEMA",permit=self.resign_permit(extra="untrusted"))
    def test_25_malformed_signature(self):
        bad={**self.permit,"signature":"not-base64!"}
        self.deny("INVALID_PERMIT_SIGNATURE",permit=bad)
    def test_26_same_key_roles_denied(self):
        self.deny("INVALID_POLICY",policy={**self.policy,"authority_key":self.b.public_key()})
    def test_27_malformed_clock(self):
        self.deny("TIME_INVALID",now=True)
    def test_28_wrong_record_type(self):
        self.deny("INVALID_SCHEMA",permit=self.resign_permit(type="build-attestation-v1"))
    def test_29_unsigned_build(self):
        self.deny("INVALID_ENVELOPE",attestation=None)
    def test_30_noncanonical_permit_id(self):
        self.deny("INVALID_SCHEMA",permit=self.resign_permit(permit_id="arbitrary"))
    def test_31_untrusted_context_missing(self):
        self.deny("INVALID_CONTEXT",context={})
    def test_32_state_schema_unavailable(self):
        bad=self.state.with_name("broken.sqlite")
        with sqlite3.connect(bad) as db: db.execute("CREATE TABLE irrelevant(v TEXT)")
        self.deny("STATE_UNAVAILABLE",state_path=bad)
    def test_33_invalid_field_type(self):
        self.deny("INVALID_SCHEMA",permit=self.resign_permit(epoch=True))
    def test_34_valid_signature_different_destination(self):
        self.deny("DESTINATION_MISMATCH",permit=self.resign_permit(destination="unauthorized"))
    def test_35_valid_signature_different_deployer(self):
        self.deny("DEPLOYER_MISMATCH",permit=self.resign_permit(deployer="another"))
    def test_36_denial_does_not_consume(self):
        self.deny("DESTINATION_MISMATCH",context={**self.ctx,"destination":"wrong"})
        self.assertEqual(self.run_gate()["decision"],"ALLOW")
    def test_44_wire_to_admission(self):
        result=check_wire(self.artifact,canonical(self.att),canonical(self.permit),self.ctx,self.now,self.policy,self.state)
        self.assertEqual(result,{"decision":"ALLOW","reason":"AUTHORIZED_ONCE"})
    def test_45_wire_duplicate_rejected_before_consumption(self):
        duplicate=canonical(self.permit).replace(b'"key_id":',b'"key_id":"malicious","key_id":',1)
        result=check_wire(self.artifact,canonical(self.att),duplicate,self.ctx,self.now,self.policy,self.state)
        self.assertEqual(result,{"decision":"DENY","reason":"INVALID_ENVELOPE"})
        self.assertEqual(self.run_gate()["decision"],"ALLOW")
if __name__=="__main__":
    unittest.main()
