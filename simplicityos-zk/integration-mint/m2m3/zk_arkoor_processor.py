#!/usr/bin/env python3
"""zk_arkoor_processor: the CDK payment processor (gRPC, cdk_payment_processor.proto) for the `arkoor`
custom method, in front of the ZK blind reserve. Forked from
~/cashu-simplicityos/processor/arkoor_processor.py; the gRPC surface is identical.

What changes (parity/PLAN.md): only the melt. The processor is the *user* of the blind protocol. It never
talks to the co-signer itself: it calls the blind-pay entry point M1 publishes (integration-mint/BLINDPAY.md)
through $BLINDPAY (integration-mint/blindpay.sh, BLINDPAY.md):

  $BLINDPAY address                                   the reserve's address (a mint quote's request)
  $BLINDPAY receive --amount N --quote Q               blocks until N sat land -> {"status":"received",...}
  $BLINDPAY pay --path melt|sweep --amount X --dest D --quote Q --liab N
      exit 0 {"status":"paid","txid",...} | exit 3 {"status":"refused","stage","reason"} | exit 2 error

- Mint quote (CreatePayment): the reserve's address from `$BLINDPAY receive`; the landed deposit is reported
  on WaitPaymentEvent, exactly as before.
- Melt (MakePayment): returns PENDING at once and runs the blind melt in a background thread (one proof is
  ~35 s; a whole Ark payment takes minutes). The outcome goes to CDK as a PaymentSuccessful (txid as the
  payment proof) or PaymentFailed event on WaitPaymentEvent, and on CheckOutgoingPayment. A refusal rolls the
  melt back in CDK, so alice's ecash stays unspent.
- Liabilities for L: the mint's own database, keyset_amounts (issued - redeemed), as the plain cashu-mint.sh
  reads it. CDK marks a melt's inputs redeemed only when the melt settles, so for a melt L attests the
  liabilities after it, (issued - redeemed) - x. A sweep burns no ecash: L attests issued - redeemed.

Environment: PROTO, BLINDPAY, MINT_DB (the mint's sqlite file, may appear after start), STATE_DIR,
PROCESSOR_ADDR.
"""
import glob
import json
import os
import queue
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from concurrent import futures

import grpc
from grpc_tools import protoc

PROTO = os.environ["PROTO"]
_gen = tempfile.mkdtemp(prefix="cdkpp-")
protoc.main(["protoc", f"-I{os.path.dirname(PROTO)}", f"--python_out={_gen}", f"--grpc_python_out={_gen}", PROTO])
sys.path.insert(0, _gen)
import payment_processor_pb2 as pb  # noqa: E402
import payment_processor_pb2_grpc as pbg  # noqa: E402

BLINDPAY = os.environ["BLINDPAY"]
SD = os.environ["STATE_DIR"]
MINT_DIR = os.environ.get("MINT_DIR", "")
METHOD = "arkoor"
os.makedirs(SD, exist_ok=True)
LEDGER_FILE = os.path.join(SD, "ledger.json")
JOURNAL = os.path.join(SD, "processor-journal.jsonl")


def log(*a):
    print("[zk-arkoor-processor]", *a, file=sys.stderr, flush=True)


def journal(**rec):
    rec["t"] = time.time()
    with open(JOURNAL, "a") as f:
        f.write(json.dumps(rec) + "\n")


def jload(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return default


def jsave(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=1)
    os.replace(tmp, path)


lock = threading.Lock()      # one reserve spend at a time (one open nonce per key)
events: "queue.Queue[pb.PaymentEventResponse]" = queue.Queue()
incoming = {}     # quote_id -> amount received
outgoing = {}     # quote_id -> (status, amount, proof or reason)
melt_quotes = {}  # quote_id -> (address, amount)


def mint_db():
    p = os.environ.get("MINT_DB")
    if p and os.path.exists(p):
        return p
    hits = sorted(glob.glob(os.path.join(MINT_DIR, "*.sqlite"))) if MINT_DIR else []
    if not hits:
        raise RuntimeError("the mint database is not there yet")
    return hits[0]


def liabilities():
    """issued - redeemed from the mint's keyset_amounts, exactly as cashu-mint.sh reads it."""
    con = sqlite3.connect(f"file:{mint_db()}?mode=ro", uri=True, timeout=10)
    try:
        (v,) = con.execute("select coalesce(sum(total_issued) - sum(total_redeemed), 0) from keyset_amounts").fetchone()
    finally:
        con.close()
    return int(v)


def ledger_add(kind, amount, quote_id, extra=None):
    led = jload(LEDGER_FILE, {"deposited": 0, "melted": 0, "events": []})
    led["deposited" if kind == "deposit" else "melted"] += amount
    led["events"].append(dict({"kind": kind, "amount": amount, "quote": quote_id, "t": int(time.time())}, **(extra or {})))
    jsave(LEDGER_FILE, led)


def blindpay(*args):
    p = subprocess.run([BLINDPAY, *map(str, args)], capture_output=True, text=True,
                       env={k: v for k, v in os.environ.items() if k != "ZK_IN_NIX"})  # blindpay.sh enters its own shell
    journal(event="blindpay", args=[str(a) for a in args], rc=p.returncode, stdout=p.stdout.strip()[-600:])
    with open(os.path.join(SD, "blindpay.stderr"), "a") as f:
        f.write(f"--- {time.strftime('%T')} {args[:2]} rc={p.returncode}\n{p.stderr}")
    last = (p.stdout.strip().splitlines() or ["{}"])[-1]
    try:
        out = json.loads(last)
    except ValueError:
        out = {"raw": p.stdout.strip()[-400:]}
    return p.returncode, out


def receive_into_reserve(quote_id, amount, ready):
    rc, a = blindpay("address")
    addr = a.get("address") or a.get("reserve_address") or a.get("raw")
    ready.put(addr if rc == 0 and addr else None)
    if not addr or rc != 0:
        log(f"receive {quote_id}: no address: {a}")
        return
    rc, got = blindpay("receive", "--amount", amount, "--quote", quote_id, "--timeout", 900)
    if rc != 0 or got.get("status") != "received":
        log(f"deposit for {quote_id} failed: rc={rc} got={got}")
        return
    with lock:
        incoming[quote_id] = int(got["amount_sat"])
        ledger_add("deposit", incoming[quote_id], quote_id)
    journal(event="deposit", quote=quote_id, amount=incoming[quote_id])
    log(f"deposit {quote_id}: {incoming[quote_id]} sat landed in the reserve")
    events.put(pb.PaymentEventResponse(payment_received=pb.WaitIncomingPaymentResponse(
        payment_identifier=pb.PaymentIdentifier(type=pb.PAYMENT_IDENTIFIER_TYPE_CUSTOM_ID, id=quote_id),
        payment_amount=pb.AmountMessage(value=incoming[quote_id], unit="sat"),
        payment_id=str(got.get("outpoint") or quote_id))))


def run_melt(quote_id, address, x):
    """Background: L's record from the mint DB, then the blind melt. Report Paid or Failed to CDK."""
    ident = pb.PaymentIdentifier(type=pb.PAYMENT_IDENTIFIER_TYPE_CUSTOM_ID, id=quote_id)
    t0 = time.time()
    try:
        with lock:
            db_liab = liabilities()
            liab = db_liab - x  # the melt's inputs are still unredeemed in the DB until it settles
            journal(event="melt-start", quote=quote_id, amount=x, dest=address, db_liab=db_liab, liab=liab)
            log(f"melt {quote_id}: {x} sat to {address}; liabilities {db_liab} in the DB, {liab} after this melt")
            rc, out = blindpay("pay", "--path", "melt", "--amount", x, "--dest", address, "--quote", quote_id, "--liab", liab)
        if rc == 0 and out.get("status") == "paid" and out.get("txid"):
            txid = out["txid"]
            outgoing[quote_id] = (pb.QUOTE_STATE_PAID, x, txid)
            ledger_add("melt", x, quote_id, {"txid": txid})
            journal(event="melt-paid", quote=quote_id, amount=x, txid=txid, secs=round(time.time() - t0, 1))
            log(f"melt {quote_id}: PAID {x} sat, txid {txid} ({time.time() - t0:.0f} s)")
            events.put(pb.PaymentEventResponse(payment_successful=pb.PaymentSuccessfulResponse(
                quote_id=quote_id, details=pb.MakePaymentResponse(
                    payment_identifier=ident, status=pb.QUOTE_STATE_PAID, payment_proof=txid,
                    total_spent=pb.AmountMessage(value=x, unit="sat")))))
            return
        reason = (f"reserve refused ({out.get('stage')}): {out.get('reason')}" if rc == 3
                  else f"blindpay error rc={rc}: {json.dumps(out)[:300]}")
    except Exception as e:  # noqa: BLE001
        reason = f"processor error: {e}"
    outgoing[quote_id] = (pb.QUOTE_STATE_FAILED, 0, reason)
    journal(event="melt-failed", quote=quote_id, amount=x, reason=reason, secs=round(time.time() - t0, 1))
    log(f"melt {quote_id} FAILED: {reason}")
    events.put(pb.PaymentEventResponse(payment_failed=pb.PaymentFailedResponse(quote_id=quote_id, reason=reason)))


class Processor(pbg.CdkPaymentProcessorServicer):
    def GetSettings(self, request, context):
        return pb.SettingsResponse(unit="sat", custom={METHOD: json.dumps(
            {"request": "ark_address", "extra": {"amount_sat": "positive_integer"}, "fee": "zero"})})

    def CreatePayment(self, request, context):
        o = request.options
        if not o.HasField("custom"):
            context.abort(grpc.StatusCode.UNIMPLEMENTED, "only the arkoor custom method")
        c = o.custom
        amount = c.amount.value if c.HasField("amount") else 0
        if amount <= 0:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "an amount is required")
        if incoming:
            context.abort(grpc.StatusCode.FAILED_PRECONDITION, "this demo reserve holds one coin; it is already funded")
        ready = queue.Queue()
        threading.Thread(target=receive_into_reserve, args=(c.quote_id, amount, ready), daemon=True).start()
        address = ready.get(timeout=600)
        if not address:
            context.abort(grpc.StatusCode.UNAVAILABLE, "the reserve gave no address")
        journal(event="mint-quote", quote=c.quote_id, amount=amount, address=address)
        log(f"mint quote {c.quote_id}: {amount} sat to {address}")
        return pb.CreatePaymentResponse(
            request_identifier=pb.PaymentIdentifier(type=pb.PAYMENT_IDENTIFIER_TYPE_CUSTOM_ID, id=c.quote_id),
            request=address)

    def GetPaymentQuote(self, request, context):
        extra = json.loads(request.extra_json) if request.HasField("extra_json") and request.extra_json else {}
        amount = int(extra.get("amount_sat") or (request.amount.value if request.HasField("amount") else 0))
        if amount <= 0:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "extra.amount_sat is required")
        melt_quotes[request.quote_id] = (request.request, amount)
        return pb.PaymentQuoteResponse(
            request_identifier=pb.PaymentIdentifier(type=pb.PAYMENT_IDENTIFIER_TYPE_CUSTOM_ID, id=request.quote_id),
            amount=pb.AmountMessage(value=amount, unit="sat"), fee=pb.AmountMessage(value=0, unit="sat"),
            state=pb.QUOTE_STATE_UNPAID)

    def MakePayment(self, request, context):
        c = request.payment_options.custom
        address, amount = melt_quotes.get(c.quote_id, (c.offer, c.amount.value))
        ident = pb.PaymentIdentifier(type=pb.PAYMENT_IDENTIFIER_TYPE_CUSTOM_ID, id=c.quote_id)
        if c.quote_id in outgoing:  # idempotent: CDK may ask again
            st, amt, proof = outgoing[c.quote_id]
            return pb.MakePaymentResponse(payment_identifier=ident, status=st,
                                          total_spent=pb.AmountMessage(value=amt, unit="sat"),
                                          payment_proof=proof if st == pb.QUOTE_STATE_PAID else None)
        outgoing[c.quote_id] = (pb.QUOTE_STATE_PENDING, 0, "")
        threading.Thread(target=run_melt, args=(c.quote_id, address, amount), daemon=True).start()
        return pb.MakePaymentResponse(payment_identifier=ident, status=pb.QUOTE_STATE_PENDING,
                                      total_spent=pb.AmountMessage(value=0, unit="sat"))

    def CheckIncomingPayment(self, request, context):
        q = request.request_identifier.id
        if q in incoming:
            return pb.CheckIncomingPaymentResponse(payments=[pb.WaitIncomingPaymentResponse(
                payment_identifier=request.request_identifier,
                payment_amount=pb.AmountMessage(value=incoming[q], unit="sat"), payment_id=q)])
        return pb.CheckIncomingPaymentResponse()

    def CheckOutgoingPayment(self, request, context):
        status, amount, proof = outgoing.get(request.request_identifier.id, (pb.QUOTE_STATE_UNKNOWN, 0, ""))
        return pb.MakePaymentResponse(payment_identifier=request.request_identifier, status=status,
                                      total_spent=pb.AmountMessage(value=amount, unit="sat"),
                                      payment_proof=proof if status == pb.QUOTE_STATE_PAID else None)

    def WaitPaymentEvent(self, request, context):
        while context.is_active():
            try:
                yield events.get(timeout=1)
            except queue.Empty:
                continue


def main():
    addr = os.environ.get("PROCESSOR_ADDR", "127.0.0.1:19850")
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    pbg.add_CdkPaymentProcessorServicer_to_server(Processor(), server)
    server.add_insecure_port(addr)
    server.start()
    log(f"listening on {addr}; blind pay via {BLINDPAY}")
    server.wait_for_termination()


if __name__ == "__main__":
    main()
