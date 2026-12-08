let account = {};
const get = id => document.getElementById(id);
const protectedPages = new Set(["student", "admin", "documents", "profile", "semesters"]);

function allowedScholarshipPage(name) {
    if (!protectedPages.has(name)) return name;
    if (!account.role) return "login";
    if (account.role === "admin") return "admin";
    return name === "admin" ? "student" : name;
}

function scholarshipPageChanged(name) {
    if (protectedPages.has(name)) {
        refreshScholarship().catch(error => {
            const status = {student: "student-status", documents: "upload-status", admin: "review-status"}[name];
            if (status) get(status).textContent = error.message;
        });
    }
}

async function api(path, payload) {
    const options = {};
    if (payload !== undefined) {
        options.method = "POST";
        options.headers = {"Content-Type": "application/json", "X-CSRF-Token": account.csrf || ""};
        options.body = JSON.stringify(payload);
    }
    let response;
    try {
        response = await fetch(path, options);
    } catch {
        throw new Error("Start the local application server to use this workflow.");
    }
    const data = await response.json();
    if (!response.ok) throw new Error(data.error);
    return data;
}

function showAccount() {
    for (const tab of document.querySelectorAll(".tab[data-page]")) {
        const page = tab.dataset.page;
        tab.hidden = protectedPages.has(page) && allowedScholarshipPage(page) !== page;
    }
    get("logout").hidden = !account.role;
    get("student-name").textContent = account.name ? "Welcome, " + account.name : "";
    get("profile-name").textContent = account.name || "";
    get("profile-email").textContent = account.email || "";
}

function element(tag, text, className) {
    const node = document.createElement(tag);
    if (text) node.textContent = text;
    if (className) node.className = className;
    return node;
}

async function refreshScholarship() {
    const data = await api("/api/applications");
    if (account.role === "admin") {
        renderApplications(get("admin-results"), data, true);
    } else if (account.role === "student") {
        renderApplications(get("student-results"), data);
        renderApplications(get("document-results"), data, false, true);
        const select = get("upload-form").elements.application;
        select.replaceChildren();
        for (const application of data.filter(item => item.status === "submitted")) {
            select.add(new Option("Application " + application.id, application.id));
        }
        get("upload-form").querySelector("button").disabled = select.length === 0;
    }
}

function renderApplications(target, items, admin = false, documentsOnly = false) {
    target.replaceChildren();
    if (!items.length) target.append(element("p", "No applications yet."));
    for (const item of items) {
        const card = element("article", "", "workflow-item");
        const title = admin ? item.name + " · Application " + item.id : "Application " + item.id;
        card.append(element("h3", title + " · " + item.status));
        if (!documentsOnly) card.append(element("p", item.statement));
        for (const doc of item.documents) {
            const link = element("a", doc.name);
            link.href = "/api/documents/" + doc.id;
            const line = element("p");
            line.append(link);
            card.append(line);
        }
        if (admin && item.status === "submitted") {
            for (const status of ["approved", "rejected"]) {
                const button = element("button", status === "approved" ? "Approve" : "Reject", "btn btn-outline");
                button.addEventListener("click", async () => {
                    try {
                        await api("/api/applications/" + item.id + "/review", {status});
                        await refreshScholarship();
                        get("review-status").textContent = "Application " + status + ".";
                    } catch (error) {
                        get("review-status").textContent = error.message;
                    }
                });
                card.append(button);
            }
        }
        target.append(card);
    }
}

function bindForm(id, status, action) {
    const form = get(id);
    form.addEventListener("submit", async event => {
        event.preventDefault();
        get(status).textContent = "";
        const button = form.querySelector("button[type=submit]");
        button.disabled = true;
        try {
            await action(new FormData(form), form);
        } catch (error) {
            get(status).textContent = error.message;
        } finally {
            button.disabled = false;
        }
    });
}

document.addEventListener("DOMContentLoaded", async () => {
    showAccount();
    get("show-register").onclick = () => { get("register-form").hidden = !get("register-form").hidden; };
    bindForm("register-form", "auth-status", async (data, form) => {
        const result = await api("/api/register", Object.fromEntries(data));
        form.reset();
        form.hidden = true;
        get("auth-status").textContent = result.message;
    });
    bindForm("login-form", "auth-status", async (data, form) => {
        account = await api("/api/login", Object.fromEntries(data));
        form.reset();
        showAccount();
        goPage(account.role === "admin" ? "admin" : "student");
    });
    bindForm("application-form", "student-status", async (data, form) => {
        await api("/api/applications", {statement: data.get("statement")});
        form.reset();
        await refreshScholarship();
        get("student-status").textContent = "Application submitted.";
    });
    bindForm("upload-form", "upload-status", async (data, form) => {
        const file = data.get("document");
        if (!file.size || file.size > 2097152) throw new Error("Select a file up to 2 MB.");
        const content = await new Promise((resolve, reject) => {
            const reader = new FileReader();
            reader.onload = () => resolve(reader.result.split(",")[1]);
            reader.onerror = () => reject(new Error("Could not read the selected file."));
            reader.readAsDataURL(file);
        });
        await api("/api/applications/" + data.get("application") + "/documents", {name: file.name, content});
        form.reset();
        await refreshScholarship();
        get("upload-status").textContent = "Document uploaded.";
    });
    get("logout").onclick = async () => {
        try {
            await api("/api/logout", {});
            account = {};
            showAccount();
            goPage("login");
        } catch (error) {
            const page = document.querySelector(".page.active")?.id;
            const status = {"page-student": "student-status", "page-documents": "upload-status",
                "page-admin": "review-status"}[page];
            if (status) get(status).textContent = error.message;
        }
    };
    try {
        account = await api("/api/session");
        showAccount();
    } catch {
        // The marketing page also works as a static preview.
    }
});
