"""Demonstrate the approved synthetic flow with fresh ephemeral keys each run."""
import base64, json, sqlite3, tempfile, uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from adapter import Service, initialize, fingerprint, verify_receipt
from guard import canonical,digest

def envelope(kind,body,key,key_id):
    sig=key.sign(("OPTIMUS-DAG-LAB-v1:"+kind+"\0").encode()+canonical(body))
    return {"body":body,"key_id":key_id,"signature":base64.b64encode(sig).decode("ascii")}

def main():
    with tempfile.TemporaryDirectory() as td:
        db=Path(td)/"state.sqlite"; initialize(db)
        b,a,s=(Ed25519PrivateKey.generate() for _ in range(3))
        art=b"synthetic release bytes (never executed)"
        ctx={"destination":"lab-project/production","deployer":"trusted-ci"}
        now=1798660000
        policy={"repository_id":"repo:synthetic:314","revisions":frozenset({"a"*40}),"builder_id":"builder-01",
                "builder_key":b.public_key(),"authority_id":"authority-01","authority_key":a.public_key(),
                "epoch":1,**ctx,"max_ttl":300}
        att=envelope("attestation",{"type":"build-attestation-v1","artifact_sha256":digest(art),
                     "repository_id":policy["repository_id"],"revision":"a"*40,"builder_id":"builder-01"},b,"builder-01")
        pid=str(uuid.uuid4())
        per=envelope("permit",{"type":"deployment-permit-v1","permit_id":pid,
               "artifact_sha256":digest(art),"attestation_sha256":digest(canonical(att)),
               "epoch":1,**ctx,"issued_at":now-10,"expires_at":now+100},a,"authority-01")
        att,per=canonical(att),canonical(per)
        service=Service(state_path=db,policy=policy,receipt_key=s,clock=lambda:now)
        missing=service.deploy(artifact=art,attestation=att,permit=None,context=ctx)
        clone=service.deploy(artifact=art,attestation=att,permit=per,context={**ctx,"deployer":"cloned-ci"})
        with ThreadPoolExecutor(max_workers=8) as ex:
            results=list(ex.map(lambda _:service.deploy(artifact=art,attestation=att,permit=per,context=ctx),range(8)))
        wins=[x for x in results if x["decision"]=="SIMULATED_DEPLOYED"]
        replays=[x for x in results if x["reason"]=="REPLAY"]
        # Simulate lost response: instantiate another service and recover recorded receipt.
        service=Service(state_path=db,policy=policy,receipt_key=s,clock=lambda:now+1000)
        recovered=service.recover(permit_id=pid,request_hash=fingerprint(art,att,per),context=ctx)
        wrong=service.recover(permit_id=pid,request_hash="0"*64,context=ctx)
        with sqlite3.connect(db) as conn:
            consumed=conn.execute("SELECT COUNT(*) FROM consumed").fetchone()[0]
            effects=conn.execute("SELECT COUNT(*) FROM effects").fetchone()[0]
        ok=(missing["decision"]==clone["decision"]==wrong["decision"]=="DENY" and
            len(wins)==1 and len(replays)==7 and consumed==effects==1 and
            recovered["decision"]=="RECOVERED" and recovered["receipt"]==wins[0]["receipt"] and
            verify_receipt(recovered["receipt"],s.public_key()))
        output={"status":"PASS" if ok else "FAIL","scope":"local synthetic target; no executable artifact",
                "no_permit":missing,"copied_pipeline":clone,"concurrent_requests":8,
                "accepted":len(wins),"replay_denials":len(replays),"consumed":consumed,"simulated_effects":effects,
                "wrong_recovery":wrong,"recovered_original":recovered,
                "ephemeral_receipt_public_key_base64":base64.b64encode(s.public_key().public_bytes_raw()).decode("ascii")}
        print(json.dumps(output,indent=2))
        return 0 if ok else 1
if __name__=="__main__": raise SystemExit(main())
