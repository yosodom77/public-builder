"""store.py <sealed file>...: put this run's sealed files (*.pbenc) in the MicroCI store in Connections, which the owner's
MicroHydra reads (its plugin microci, sealstore.go).

There is no stored key: each part carries this job's own GitHub OIDC token, made for that store alone. The store checks it
with GitHub's published keys and takes project, run and attempt from it, so a job can only write its own run's files.
Prints one word for the public line (ok, oidc, or put:<HTTP code>); everything else stays out of it.
"""
import base64, json, os, subprocess, sys, tempfile, time, uuid

URL = "https://api.connectionsapi.com/v2/webhooks/@connections/microci-store/putPart"
AUDIENCE = "connections-microci-store"
PART = 3 * 1024 * 1024
MAX_PARTS = 170


def token():
    # the request's own token goes in on curl's stdin, so it is in no process list
    r = subprocess.run(["curl", "-sf", "--max-time", "30", "-K", "-"], capture_output=True, text=True,
                       input='header = "Authorization: bearer %s"\nurl = "%s&audience=%s"\n'
                       % (os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"], os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"], AUDIENCE))
    return json.loads(r.stdout)["value"]


def put(part, tmp):
    """One part, tried 5 times over about a minute with a new token each time: "" when it is stored."""
    why = "oidc"
    for wait in (2, 5, 15, 30, 0):
        try:
            body = json.dumps(dict(part, token=token()))
        except Exception:
            why = "oidc"
        else:
            with open(tmp, "w") as f:
                f.write(body)
            r = subprocess.run(["curl", "-s", "--max-time", "120", "-o", tmp + ".out", "-w", "%{http_code}", "-H",
                                "content-type: application/json", "--data-binary", "@" + tmp, URL], capture_output=True, text=True)
            code = r.stdout.strip()[-3:]
            if code == "200":
                return ""
            why = "put:" + (code if code.isdigit() else "000")
            if code in ("400", "403", "413"):
                break  # the same answer every time
        time.sleep(wait)
    return why


def main():
    with tempfile.TemporaryDirectory() as d:
        tmp = os.path.join(d, "part")
        for path in sys.argv[1:]:
            total = max(1, (os.path.getsize(path) + PART - 1) // PART)
            if total > MAX_PARTS:
                return "toolarge"
            upload = uuid.uuid4().hex
            with open(path, "rb") as f:
                for i in range(total):
                    why = put({"file": os.path.basename(path), "upload": upload, "index": i, "total": total,
                               "dataBase64": base64.b64encode(f.read(PART)).decode()}, tmp)
                    if why:
                        return why
    return "ok"


print(main())
