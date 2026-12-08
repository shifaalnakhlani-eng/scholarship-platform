import base64
from contextlib import closing
import http.client
import json
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import threading
import unittest

from server import connect, create_user, make_server

DEMO_PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVQIHWP4z8DwHwAFgAI/ScLbtAAAAABJRU5ErkJggg==")


class Workflow(unittest.TestCase):
    def test_student_document_and_admin_review(self):
        with TemporaryDirectory() as directory:
            database = Path(directory) / "test.sqlite"
            with make_server(database, 0) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    self.exercise(server.server_port, database)
                finally:
                    server.shutdown()
                    thread.join()

    def exercise(self, port, database):
        def request(path, expected, body=None, cookie="", csrf="", origin=None, binary=False):
            headers = {}
            if cookie:
                headers["Cookie"] = cookie
            if body is not None:
                headers.update({"Content-Type": "application/json", "X-CSRF-Token": csrf})
            if origin:
                headers["Origin"] = origin
            with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as client:
                client.request("GET" if body is None else "POST", path,
                               None if body is None else json.dumps(body), headers)
                response = client.getresponse()
                result = response.read()
                self.assertEqual(response.status, expected, result)
                token = response.getheader("Set-Cookie", "").split(";", 1)[0]
                return (result if binary else json.loads(result), token)

        password = secrets.token_urlsafe(22)
        admin = {"email": "reviewer@example.invalid", "name": "Demo Reviewer", "password": password}
        student = {"email": "student@example.invalid", "name": "Demo Applicant", "password": password}
        peer = {"email": "peer@example.invalid", "name": "Demo Peer", "password": password}
        with closing(connect(database)) as db, db:
            create_user(db, admin, "admin")

        request("/api/applications", 401)
        request("/api/register", 403, student, origin="https://example.invalid")
        request("/api/register", 201, {**student, "role": "admin"})
        request("/api/register", 201, peer)
        request("/api/login", 401, {**student, "password": "wrong"})
        me, session = request("/api/login", 200, student)
        self.assertEqual(me["role"], "student")
        request("/api/applications", 403, {"statement": "This application is a test."}, session)
        data, _ = request("/api/applications", 201,
                          {"statement": "Fictional scholarship workflow for local testing."}, session, me["csrf"])
        application = f"/api/applications/{data['id']}"
        request(application + "/documents", 400,
                {"name":"wrong.png", "content":"ZHVtbXk="}, session, me["csrf"])
        request(application + "/documents", 201,
                {"name":"demo.png", "content":base64.b64encode(DEMO_PNG).decode()}, session, me["csrf"])
        entries, _ = request("/api/applications", 200, cookie=session)
        doc = f"/api/documents/{entries[0]['documents'][0]['id']}"
        self.assertEqual(request(doc, 200, cookie=session, binary=True)[0], DEMO_PNG)
        _, other_session = request("/api/login", 200, peer)
        self.assertEqual(request("/api/applications", 200, cookie=other_session)[0], [])
        request(doc, 404, cookie=other_session)
        request(application + "/review", 404, {"status":"approved"}, session, me["csrf"])
        reviewer, reviewer_session = request("/api/login", 200, admin)
        request(doc, 200, cookie=reviewer_session, binary=True)
        request(application + "/review", 200, {"status":"approved"}, reviewer_session, reviewer["csrf"])
        request(application + "/review", 409, {"status":"rejected"}, reviewer_session, reviewer["csrf"])
        self.assertEqual(request("/api/applications", 200, cookie=session)[0][0]["status"], "approved")
        request("/api/logout", 200, {}, session, me["csrf"])
        request("/api/applications", 401, cookie=session)


if __name__ == "__main__":
    unittest.main()
