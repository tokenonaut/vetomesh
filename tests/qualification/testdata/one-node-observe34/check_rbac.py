"""Inspect two existing, independently issued reader tokens in the named guest."""

import json
from pathlib import Path
import socket
import ssl
import sys
import urllib.error
import urllib.request

if not __debug__:
    raise SystemExit("effective RBAC QA requires Python assertions")

ORIGIN = "https://127.0.0.1:6443"
NAMESPACE = "vm34"


def verify(directory, slot):
    reader = f"vm34-{slot}-reader"
    token = (directory / f"{slot}-token").read_text().strip()
    assert token and all(c.isalnum() or c in ".-_" for c in token), reader
    expected_user = f"system:serviceaccount:vm34:{reader}"
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.load_verify_locations(cafile=str(directory / "kube-ca.pem"))
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args):
            return None
    # No proxy, admin kubeconfig, client certificate or login fallback.
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=tls), NoRedirect())

    def request(path, obj=None):
        req = urllib.request.Request(ORIGIN+path, data=None if obj is None else json.dumps(obj).encode(),
                                     headers={"Authorization":"Bearer "+token, "Content-Type":"application/json"})
        try:
            with client.open(req,timeout=10) as response:
                body = response.read(2*1024*1024+1)
                assert len(body) <= 2*1024*1024
                return response.status, json.loads(body)
        except urllib.error.HTTPError as exc:
            return exc.code, {}

    status, who = request("/apis/authentication.k8s.io/v1/selfsubjectreviews",
                           {"apiVersion":"authentication.k8s.io/v1", "kind":"SelfSubjectReview"})
    assert status in (200,201), ("whoami",reader,status)
    info = who["status"]["userInfo"]
    assert info["username"] == expected_user
    expected_groups = {"system:authenticated","system:serviceaccounts","system:serviceaccounts:vm34"}
    assert expected_groups == set(info["groups"]), ("groups",reader)
    checks = [
        ("list", "pods", "", "vm34",slot=="pod"), ("watch","pods","","vm34",slot=="pod"),
        ("list", "pods", "", "default",False), ("list","pods","","kube-system",False), ("list","pods","","",False),
        ("list","nodes","","",slot=="node"), ("watch","nodes","","",slot=="node"),
        ("get","nodes","proxy","",False), ("get","pods","","vm34",False), ("get","nodes","","",False),
        ("get","secrets","","vm34",False), ("list","secrets","","vm34",False),
        ("create","pods","exec","vm34",False), ("create","pods","","vm34",False),
        ("patch","pods","","vm34",False), ("delete","pods","","vm34",False), ("patch","nodes","","",False),
        ("create","serviceaccounts","token","vm34",False),
    ]
    for verb,resource,subresource,namespace,expected in checks:
        attr = {"group":"","version":"v1","verb":verb,"resource":resource}
        if namespace: attr["namespace"] = namespace
        if subresource: attr["subresource"] = subresource
        status, review = request("/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", {
            "apiVersion":"authorization.k8s.io/v1", "kind":"SelfSubjectAccessReview", "spec":{"resourceAttributes":attr}})
        assert status in (200,201), (reader,attr,status)
        result = review["status"]
        assert result["allowed"] is expected and not result.get("evaluationError"), (reader,attr,result.get("allowed"))
    for path, want in (("/api/v1/namespaces/vm34/pods?limit=1",slot=="pod"),("/api/v1/nodes?limit=1",slot=="node")):
        status, body = request(path)
        assert status == (200 if want else 403), (reader,path,status)
        if want:
            assert len(body["items"]) == 1
    return {"reader":reader,"usernameMatched":True,"groupsMatched":sorted(expected_groups),
            "accessReviewChecks":len(checks),"allowed":[f"{v} {r} {ns or 'cluster'}" for v,r,s,ns,ok in checks if ok],
            "directListChecks":2,"crossReaderListForbidden":True}


if __name__ == "__main__":
    assert socket.gethostname().split(".")[0] == "vm34-node"
    root = Path(sys.argv[1])
    print(json.dumps({"rbac":"PASS","readers":[verify(root,slot) for slot in ("pod","node")]}))
