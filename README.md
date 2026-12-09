# Scholarship Platform

A scholarship portal built on the original HTML and CSS design. The Python server provides a local SQLite database, student registration, sign-in, applications, private document uploads, and administrator review.

## Preview

![Original scholarship landing page rendered in a browser](previews/landing.png)

![Student dashboard showing a submitted fictional application](previews/student-dashboard.png)

## Run locally

Install Python 3.10 or newer. Run these commands from the repository root.

```sh
python server.py --create-admin reviewer@example.invalid
python server.py
```

Open [the local app](http://127.0.0.1:8094). Register as a student from the Login screen, submit an application, and attach supporting files on the Documents page. Sign in as the administrator to review submitted applications and download their attachments. The CLI creates administrators and prompts for the password.

## Data and access

The server stores data in `private/scholarship.sqlite`. Passwords are salted and hashed with scrypt. The server checks roles and record ownership, validates write request tokens, and delivers uploaded files as attachments. PDF, PNG and JPEG are accepted up to 2 MB per file.

This local implementation listens on loopback. Use a TLS reverse proxy, deployment-specific retention and upload scanning before accepting real applications. Semester and GPA records require a separate academic data source.

## Run the tests

```sh
python -m unittest test_server.py
```

The workflow tests registration, successful and failed sign-in, application submission, upload validation, private document access, admin-only review, and sign-out using a temporary database.

Playwright also verified the browser registration and sign-in screens and submitted a fictional application through the student dashboard. Preview captures are 3200 by 1960 pixels.
