#!/usr/bin/env python3
"""arkoor_processor: a CDK payment processor (gRPC, cdk_payment_processor.proto)
for the `arkoor` custom method, whose wallet is a shepherd program wallet.

The mint's reserve is one RECUR coin of the `cashu-reserve` SimplicityOS
program (overlay/shepherd-demos/demos/cashu-reserve). Its state is
(melted_in_window, window_start, bal).

- Mint quote (CreatePayment): the reserve's receive address for state
  (0, now, amount), served by `sdemo receive` until the user pays. The landed
  payment is reported on WaitPaymentEvent.
- Melt quote (GetPaymentQuote): the Ark address and amount from the wallet's
  request (extra_json {"amount_sat": N}).
- Melt (MakePayment): the next state is computed, the melt vector with the
  mint's quote signature (key Q) over the exact payment is written for the
  evidence command, and the reserve wallet sends. The SimplicityOS co-signer
  runs the program and signs only if it passes.

The quote key Q, clock K and liabilities attestor L are the demo fixture keys
held by simplicity-demos (the runner signs the records). The reserve wallet
alone cannot move the reserve: without Q's signature over the exact payment
the program refuses.

Environment: SDEMO, SRUN, RESERVE_DIR (sdemo wallet dir), STATE_DIR,
COSIGNER_URL, COSIGNER_ROOT, SIMPLICITY_BTC, BTC_* (harness/env.sh), PROTO.
"""
import json
import os
import queue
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

SDEMO = os.environ["SDEMO"]
SRUN = os.environ["SRUN"]
RES = os.environ["RESERVE_DIR"]
SD = os.environ["STATE_DIR"]
DEMO = "cashu-reserve"
METHOD = "arkoor"
WINDOW_LEN = 3600  # vectors.json fixtures: window_len
os.makedirs(SD, exist_ok=True)


def log(*a):
    print("[arkoor-processor]", *a, file=sys.stderr, flush=True)


def sd(*args, check=True, env_extra=None):
    env = dict(os.environ, SDEMO_CHANGE_SPLIT_FACTOR="1", **(env_extra or {}))
    p = subprocess.run([SDEMO, RES, *args], capture_output=True, text=True, env=env)
    with open(os.path.join(SD, "sdemo.stderr"), "a") as f:
        f.write(p.stderr)
    if check and p.returncode != 0:
        raise RuntimeError(f"sdemo {args[0]} failed ({p.returncode}): {p.stdout.strip()[-400:]}")
    return p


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


SETUP = jload(os.path.join(SD, "setup.json"))  # written by scripts/reserve-setup.sh
STATE_FILE = os.path.join(SD, "reserve-state.json")
LEDGER_FILE = os.path.join(SD, "ledger.json")
lock = threading.Lock()
events: "queue.Queue[pb.PaymentEventResponse]" = queue.Queue()
incoming = {}   # quote_id -> amount received
outgoing = {}   # quote_id -> (status, amount, proof)
melt_quotes = {}  # quote_id -> (address, amount)


def emit_states(states):
    """t(state) and the joint key for each state, from simplicity-demos (recur setup)."""
    req = dict(SETUP["base"], recur="setup", states=states)
    p = subprocess.run([SRUN, "emit", "-"], input=json.dumps(req), capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"recur setup failed: {p.stderr.strip()[-300:]}")
    return json.loads(p.stdout)["states"]


def ledger_add(kind, amount, quote_id):
    led = jload(LEDGER_FILE, {"deposited": 0, "melted": 0, "events": []})
    led["deposited" if kind == "deposit" else "melted"] += amount
    led["events"].append({"kind": kind, "amount": amount, "quote": quote_id, "t": int(time.time())})
    jsave(LEDGER_FILE, led)


def receive_into_reserve(quote_id, amount, ready):
    """Serve the reserve's receive address for state (0, now, amount) until paid."""
    now = int(time.time())
    state = [0, now, amount]
    st = emit_states([state])[0]
    addr_file = os.path.join(SD, f"addr-{quote_id}")
    out = os.path.join(SD, f"recv-{quote_id}.json")
    port = 19450 + (abs(hash(quote_id)) % 40)
    cmd = [SDEMO, RES, "receive", SETUP["program_file"], addr_file, "--port", str(port), "--timeout", "900", "--state-secret", st["t"]]
    with open(out, "w") as fo, open(os.path.join(SD, "sdemo.stderr"), "a") as fe:
        proc = subprocess.Popen(cmd, stdout=fo, stderr=fe, env=dict(os.environ, SDEMO_CHANGE_SPLIT_FACTOR="1"))
    for _ in range(300):
        if os.path.exists(addr_file) and os.path.getsize(addr_file) > 0:
            break
        time.sleep(0.2)
    ready.put(open(addr_file).read().strip())
    rc = proc.wait()
    got = jload(out, {})
    if rc != 0 or got.get("key") != st["c"]:
        log(f"deposit for {quote_id} failed: rc={rc} got={got} want key {st['c']}")
        return
    with lock:
        jsave(STATE_FILE, {"state": state, "vtxo": got.get("vtxo")})
        incoming[quote_id] = got["amount_sat"]
        ledger_add("deposit", got["amount_sat"], quote_id)
    log(f"deposit {quote_id}: {got['amount_sat']} sat landed in the reserve, state {state}")
    events.put(pb.PaymentEventResponse(payment_received=pb.WaitIncomingPaymentResponse(
        payment_identifier=pb.PaymentIdentifier(type=pb.PAYMENT_IDENTIFIER_TYPE_CUSTOM_ID, id=quote_id),
        payment_amount=pb.AmountMessage(value=got["amount_sat"], unit="sat"),
        payment_id=got.get("vtxo", quote_id))))


def melt_vector(cur, x, dest_role, nxt, t, quote_id):
    return {"path": "melt",
            "funding": {"value": cur[2], "params": {"spent_in_window": cur[0], "window_start": cur[1]}},
            "tx": {"logical_outputs": [{"value": x, "to": f"ark:{dest_role}"},
                                       {"value": cur[2] - x, "to": f"self(s={nxt[0]},w={nxt[1]})"}]},
            "evidence": [{"kind": "party_sig", "signer": "Q", "message": "melt", "fields": {"quote_id": quote_id}},
                         {"kind": "clock_attestation", "signer": "K", "message": "clock", "fields": {"t": t}}],
            "context": {"clock": {"now": t, "source": "attestor:K"}}}


def pay_melt(quote_id, address, x):
    with lock:
        rs = jload(STATE_FILE)
        if not rs:
            raise RuntimeError("the reserve holds no coin yet")
        cur = rs["state"]
        t = int(time.time())
        if t >= cur[1] + WINDOW_LEN:
            nxt = [x, t, cur[2] - x]
        else:
            nxt = [cur[0] + x, cur[1], cur[2] - x]
        script = json.loads(sd("address-script", address).stdout)["vtxo_script_hex"]
        st = emit_states([nxt])[0]
        spend = dict(SETUP["base"], dests=dict(SETUP["base"]["dests"], MELTDEST=script),
                     state=cur, vector=melt_vector(cur, x, "MELTDEST", nxt, t, quote_id))
        spend.pop("recur", None)
        spend.pop("states", None)
        jsave(SETUP["spend_file"], spend)
        sd("assign-next", SETUP["program_file"], "--state-secret", st["t"])
        p = sd("send", address, str(x), check=False)
        if p.returncode != 0:
            raise RuntimeError(f"co-signer refused or send failed: {p.stdout.strip()[-300:]}")
        jsave(STATE_FILE, {"state": nxt})
        ledger_add("melt", x, quote_id)
        log(f"melt {quote_id}: paid {x} sat to {address}; reserve state {cur} -> {nxt}")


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
        if jload(STATE_FILE):
            context.abort(grpc.StatusCode.FAILED_PRECONDITION, "this demo reserve holds one coin; it is already funded")
        ready = queue.Queue()
        threading.Thread(target=receive_into_reserve, args=(c.quote_id, amount, ready), daemon=True).start()
        address = ready.get(timeout=120)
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
        try:
            pay_melt(c.quote_id, address, amount)
            outgoing[c.quote_id] = (pb.QUOTE_STATE_PAID, amount)
            return pb.MakePaymentResponse(payment_identifier=ident, status=pb.QUOTE_STATE_PAID,
                                          total_spent=pb.AmountMessage(value=amount, unit="sat"),
                                          payment_proof=f"reserve-melt-{c.quote_id}")
        except Exception as e:  # the co-signer refused: the melt fails, ecash is not burned
            log(f"melt {c.quote_id} FAILED: {e}")
            outgoing[c.quote_id] = (pb.QUOTE_STATE_FAILED, 0)
            return pb.MakePaymentResponse(payment_identifier=ident, status=pb.QUOTE_STATE_FAILED,
                                          total_spent=pb.AmountMessage(value=0, unit="sat"))

    def CheckIncomingPayment(self, request, context):
        q = request.request_identifier.id
        if q in incoming:
            return pb.CheckIncomingPaymentResponse(payments=[pb.WaitIncomingPaymentResponse(
                payment_identifier=request.request_identifier,
                payment_amount=pb.AmountMessage(value=incoming[q], unit="sat"), payment_id=q)])
        return pb.CheckIncomingPaymentResponse()

    def CheckOutgoingPayment(self, request, context):
        status, amount = outgoing.get(request.request_identifier.id, (pb.QUOTE_STATE_UNKNOWN, 0))
        return pb.MakePaymentResponse(payment_identifier=request.request_identifier, status=status,
                                      total_spent=pb.AmountMessage(value=amount, unit="sat"))

    def WaitPaymentEvent(self, request, context):
        while context.is_active():
            try:
                yield events.get(timeout=1)
            except queue.Empty:
                continue


def main():
    addr = os.environ.get("PROCESSOR_ADDR", "127.0.0.1:19480")
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    pbg.add_CdkPaymentProcessorServicer_to_server(Processor(), server)
    server.add_insecure_port(addr)
    server.start()
    log(f"listening on {addr}; reserve wallet {RES}; program {SETUP['cmr'][:12]}")
    server.wait_for_termination()


if __name__ == "__main__":
    main()
