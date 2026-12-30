import copy, sqlite3, tempfile, unittest, uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import test_guard as fixture
from adapter import Service, initialize, fingerprint, verify_receipt

class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.GuardTests('test_01_authorized_release')
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=Path(self.f.temp.name)/'adapter.sqlite'
        initialize(self.db)
        self.receipt_key=Ed25519PrivateKey.generate()
        self.now=self.f.now
        self.service=self.make_service()
        self.att=fixture.canonical(self.f.att)
        self.per=fixture.canonical(self.f.permit)
        self.pid=self.f.pbody['permit_id']
        self.req=fingerprint(self.f.artifact,self.att,self.per)
    def make_service(self,**kw):
        args=dict(state_path=self.db,policy=self.f.policy,receipt_key=self.receipt_key,clock=lambda:self.now)
        args.update(kw)
        return Service(**args)
    def submit(self,**kw):
        args=dict(artifact=self.f.artifact,attestation=self.att,permit=self.per,context=self.f.ctx)
        args.update(kw); return self.service.deploy(**args)
    def recover(self,**kw):
        args=dict(permit_id=self.pid,request_hash=self.req,context=self.f.ctx)
        args.update(kw); return self.service.recover(**args)
    def count(self):
        with sqlite3.connect(self.db) as db:
            return tuple(db.execute('SELECT COUNT(*) FROM '+t).fetchone()[0] for t in ('consumed','effects'))
    def deny(self,expected=None,**kw):
        result=self.submit(**kw)
        self.assertEqual(result['decision'],'DENY',result)
        if expected is not None: self.assertEqual(result['reason'],expected,result)
        self.assertEqual(self.count(),(0,0))
    def test_valid_effect_and_receipt(self):
        r=self.submit()
        self.assertEqual(r['decision'],'SIMULATED_DEPLOYED')
        self.assertEqual(r['receipt']['body']['request_sha256'],self.req)
        self.assertEqual(r['receipt']['body']['artifact_sha256'],fixture.digest(self.f.artifact))
        self.assertTrue(verify_receipt(r['receipt'],self.receipt_key.public_key()))
        self.assertEqual(self.count(),(1,1))
    def test_copy_no_permit(self): self.deny('INVALID_WIRE',permit=None)
    def test_copy_valid_artifact_wrong_principal(self): self.deny('UNAUTHENTICATED_CONTEXT',context={**self.f.ctx,'deployer':'cloned-pipeline'})
    def test_wrong_target(self): self.deny('UNAUTHENTICATED_CONTEXT',context={**self.f.ctx,'destination':'other-project'})
    def test_tampered_bytes(self): self.deny('ARTIFACT_MISMATCH',artifact=self.f.artifact+b'altered')
    def test_attacker_signed_permit(self):
        self.deny('INVALID_PERMIT_SIGNATURE',permit=fixture.canonical(fixture.envelope('permit',self.f.pbody,self.f.other,'authority-01')))
    def test_wire_duplicate(self):
        self.deny('INVALID_ENVELOPE',permit=self.per.replace(b'"key_id":',b'"key_id":"attacker","key_id":',1))
    def test_expired(self):
        self.now=self.f.pbody['expires_at']; self.deny('TIME_INVALID')
    def test_revoked_authority(self):
        with sqlite3.connect(self.db) as db: db.execute('INSERT INTO revoked VALUES(?,?)',('key','authority-01'))
        self.deny('REVOKED')
    def test_revoked_permit(self):
        with sqlite3.connect(self.db) as db: db.execute('INSERT INTO revoked VALUES(?,?)',('permit',self.pid))
        self.deny('REVOKED')
    def test_replay_no_second_effect(self):
        self.assertEqual(self.submit()['decision'],'SIMULATED_DEPLOYED')
        self.assertEqual(self.submit()['reason'],'REPLAY')
        self.assertEqual(self.count(),(1,1))
    def test_parallel_one_effect(self):
        with ThreadPoolExecutor(max_workers=8) as ex: results=list(ex.map(lambda _:self.submit(),range(8)))
        self.assertEqual(sum(r['decision']=='SIMULATED_DEPLOYED' for r in results),1)
        self.assertEqual(sum(r['reason']=='REPLAY' for r in results),7)
        self.assertEqual(self.count(),(1,1))
    def test_lost_reply_exact_recovery(self):
        r=self.submit(); self.service=self.make_service()
        s=self.recover()
        self.assertEqual(s['decision'],'RECOVERED')
        self.assertEqual(s['receipt'],r['receipt'])
        self.assertEqual(self.count(),(1,1))
    def test_recovery_after_expiry_and_revocation(self):
        first=self.submit(); self.assertEqual(first['decision'],'SIMULATED_DEPLOYED'); original=first['receipt']; self.now=self.f.pbody['expires_at']+1
        with sqlite3.connect(self.db) as db: db.execute('INSERT INTO revoked VALUES(?,?)',('permit',self.pid))
        self.assertEqual(self.recover()['receipt'],original)
        self.assertEqual(self.count(),(1,1))
    def test_recovery_wrong_hash(self):
        self.submit(); self.assertEqual(self.recover(request_hash='0'*64)['decision'],'DENY')
        self.assertEqual(self.count(),(1,1))
    def test_recovery_wrong_context(self):
        self.submit(); self.assertEqual(self.recover(context={**self.f.ctx,'deployer':'alien'})['decision'],'DENY')
    def test_recovery_wrong_destination(self):
        self.submit(); self.assertEqual(self.recover(context={**self.f.ctx,'destination':'alien'})['decision'],'DENY')
    def test_recovery_unknown_id(self):
        self.assertEqual(self.recover(permit_id=str(uuid.uuid4()))['decision'],'DENY')
        self.assertEqual(self.count(),(0,0))
    def test_recovery_tampered_stored_receipt(self):
        self.submit()
        with sqlite3.connect(self.db) as db: db.execute("UPDATE effects SET receipt='{}'")
        self.assertEqual(self.recover()['decision'],'DENY')
        self.assertEqual(self.count(),(1,1))
    def test_recovery_new_untrusted_key(self):
        self.submit(); self.service=self.make_service(receipt_key=Ed25519PrivateKey.generate())
        self.assertEqual(self.recover()['decision'],'DENY')
    def test_rollback_effect_failure_keeps_permit_available(self):
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TRIGGER fail_effect BEFORE INSERT ON effects BEGIN SELECT RAISE(ABORT,'fixture failure'); END")
        self.deny()
        with sqlite3.connect(self.db) as db: db.execute('DROP TRIGGER fail_effect')
        self.assertEqual(self.submit()['decision'],'SIMULATED_DEPLOYED')
        self.assertEqual(self.count(),(1,1))
    def test_missing_state_denied_no_auto_creation(self):
        missing=self.db.with_name('absent.sqlite'); self.service=self.make_service(state_path=missing)
        self.assertEqual(self.submit()['decision'],'DENY')
        self.assertFalse(missing.exists())
    def test_invalid_state_schema(self):
        bad=self.db.with_name('bad.sqlite')
        with sqlite3.connect(bad) as db: db.execute('CREATE TABLE irrelevant(v TEXT)')
        self.service=self.make_service(state_path=bad)
        self.assertEqual(self.submit()['decision'],'DENY')
    def test_independent_receipt_key_required(self):
        self.service=self.make_service(receipt_key=self.f.a)
        self.deny('INVALID_SERVICE_CONFIGURATION')
    def test_independent_receipt_key_builder_required(self):
        self.service=self.make_service(receipt_key=self.f.b)
        self.deny('INVALID_SERVICE_CONFIGURATION')
    def test_second_proper_permit_is_distinct(self):
        self.assertEqual(self.submit()['decision'],'SIMULATED_DEPLOYED')
        self.assertEqual(self.submit(permit=fixture.canonical(self.f.resign_permit(permit_id=str(uuid.uuid4()))))['decision'],'SIMULATED_DEPLOYED')
        self.assertEqual(self.count(),(2,2))
    def test_admin_cannot_reinitialize_existing_state(self):
        self.submit()
        with self.assertRaises(FileExistsError): initialize(self.db)
        self.assertEqual(self.count(),(1,1))
    def test_bad_clock_denied(self):
        self.now=True; self.deny('TIME_INVALID')
    def test_receipt_signature_tamper(self):
        first=self.submit(); self.assertEqual(first['decision'],'SIMULATED_DEPLOYED'); r=first['receipt']; tampered=copy.deepcopy(r); tampered['body']['principal']='alien'
        self.assertFalse(verify_receipt(tampered,self.receipt_key.public_key()))
    def test_target_never_executes_artifact(self):
        artifact=b'raise RuntimeError("this must not be executed")'
        att=fixture.envelope('attestation',{**self.f.body,'artifact_sha256':fixture.digest(artifact)},self.f.b,'builder-01')
        permit=self.f.resign_permit(artifact_sha256=fixture.digest(artifact),attestation_sha256=fixture.digest(fixture.canonical(att)))
        r=self.submit(artifact=artifact,attestation=fixture.canonical(att),permit=fixture.canonical(permit))
        self.assertEqual(r['decision'],'SIMULATED_DEPLOYED'); self.assertEqual(self.count(),(1,1))

    def test_signed_wrong_destination(self):
        self.deny('DESTINATION_MISMATCH',permit=fixture.canonical(self.f.resign_permit(destination='another-lab')))
    def test_signed_wrong_deployer(self):
        self.deny('DEPLOYER_MISMATCH',permit=fixture.canonical(self.f.resign_permit(deployer='alien')))
    def test_signed_old_epoch(self):
        self.deny('POLICY_MISMATCH',permit=fixture.canonical(self.f.resign_permit(epoch=0)))
    def test_clone_source_owner_signed_but_wrong_repository(self):
        a,p=self.f.resign_att(repository_id='repo:synthetic:copy')
        self.deny('SOURCE_MISMATCH',attestation=fixture.canonical(a),permit=fixture.canonical(p))
    def test_signed_unapproved_revision(self):
        a,p=self.f.resign_att(revision='c'*40)
        self.deny('REVISION_MISMATCH',attestation=fixture.canonical(a),permit=fixture.canonical(p))
    def test_revoked_builder(self):
        with sqlite3.connect(self.db) as db: db.execute('INSERT INTO revoked VALUES(?,?)',('key','builder-01'))
        self.deny('REVOKED')
    def test_clock_is_checked_inside_write_transaction(self):
        # Competing writer cannot acquire lock while trusted clock is evaluated.
        locked=[]
        def clock():
            with sqlite3.connect(self.db,timeout=0,isolation_level=None) as db:
                try: db.execute('BEGIN IMMEDIATE')
                except sqlite3.OperationalError as e: locked.append('locked' in str(e))
                else: db.rollback(); locked.append(False)
            return self.f.pbody['expires_at']
        self.service=self.make_service(clock=clock)
        self.deny('TIME_INVALID')
        self.assertEqual(locked,[True])
    def test_missing_context(self): self.deny('UNAUTHENTICATED_CONTEXT',context={})
    def test_fingerprint_boundaries(self):
        self.assertNotEqual(fingerprint(b'a',b'bc',b'd'),fingerprint(b'ab',b'c',b'd'))
    def test_oversize_wire(self): self.deny('INVALID_WIRE',permit=b'x'*16385)
    def test_recovery_consumption_corruption(self):
        self.assertEqual(self.submit()['decision'],'SIMULATED_DEPLOYED')
        with sqlite3.connect(self.db) as db: db.execute("UPDATE consumed SET artifact='tampered'")
        self.assertEqual(self.recover()['reason'],'RECEIPT_MISMATCH')
    def test_denial_preserves_valid_permit(self):
        self.deny('UNAUTHENTICATED_CONTEXT',context={**self.f.ctx,'deployer':'alien'})
        self.assertEqual(self.submit()['decision'],'SIMULATED_DEPLOYED')
        self.assertEqual(self.count(),(1,1))
    def test_legacy_admission_cannot_consume_adapter_state(self):
        from guard import check
        r=check(self.f.artifact,self.f.att,self.f.permit,self.f.ctx,self.now,self.f.policy,self.db)
        self.assertEqual(r,{'decision':'DENY','reason':'STATE_UNAVAILABLE'})
        self.assertEqual(self.count(),(0,0))
        self.assertEqual(self.submit()['decision'],'SIMULATED_DEPLOYED')
