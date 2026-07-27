import json
import logging
import os
from datetime import datetime, timezone
from functools import wraps
from urllib.parse import quote_plus, urlencode

from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv
from flask import Flask, redirect, render_template_string, request, session, url_for
from werkzeug.middleware.proxy_fix import ProxyFix


load_dotenv()

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET_KEY", "dev-only-change-me")
app.logger.setLevel(logging.INFO)
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("FLASK_ENV") == "production",
)

oauth = OAuth(app)
auth0 = oauth.register(
    "auth0",
    client_id=os.environ.get("AUTH0_CLIENT_ID"),
    client_secret=os.environ.get("AUTH0_CLIENT_SECRET"),
    client_kwargs={"scope": "openid profile email"},
    server_metadata_url=(
        f"https://{os.environ.get('AUTH0_DOMAIN', 'example.auth0.com')}"
        "/.well-known/openid-configuration"
    ),
)


def audit_log(event, level="info", **fields):
    """Emit one-line JSON so Azure Log Analytics can parse each event."""
    payload = {
        "event": event,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        **fields,
    }
    getattr(app.logger, level)(json.dumps(payload, separators=(",", ":")))


def current_identity():
    user = session.get("user", {}).get("userinfo", {})
    return {
        "user_id": user.get("sub", "unknown"),
        "email": user.get("email", "unknown"),
    }


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user" not in session:
            audit_log(
                "unauthorized_attempt",
                level="warning",
                user_id="anonymous",
                email="unknown",
                path=request.path,
                ip=request.headers.get("X-Forwarded-For", request.remote_addr),
            )
            return redirect(url_for("login", next=request.url))
        return view(*args, **kwargs)

    return wrapped


@app.get("/")
def home():
    identity = current_identity() if "user" in session else None
    return render_template_string(
        """
        <h1>Secure Flask App</h1>
        {% if identity %}
          <p>Signed in as {{ identity.email }}</p>
          <p><a href="{{ url_for('protected') }}">Protected page</a> ·
             <a href="{{ url_for('logout') }}">Log out</a></p>
        {% else %}
          <p><a href="{{ url_for('login') }}">Log in with Auth0</a></p>
        {% endif %}
        """,
        identity=identity,
    )


@app.get("/login")
def login():
    return auth0.authorize_redirect(redirect_uri=url_for("callback", _external=True))


@app.get("/callback")
def callback():
    try:
        token = auth0.authorize_access_token()
    except Exception as exc:
        audit_log(
            "unauthorized_attempt",
            level="warning",
            user_id="anonymous",
            email="unknown",
            path=request.path,
            reason=type(exc).__name__,
        )
        return "Authentication failed", 401

    session["user"] = token
    identity = current_identity()
    audit_log("login", **identity)
    return redirect(url_for("home"))


@app.get("/protected")
@login_required
def protected():
    identity = current_identity()
    audit_log("protected_access", path=request.path, **identity)
    return render_template_string(
        "<h1>Protected</h1><p>Welcome, {{ email }}.</p><a href='{{ url_for(\"home\") }}'>Home</a>",
        email=identity["email"],
    )


@app.get("/logout")
def logout():
    session.clear()
    return redirect(
        "https://"
        + os.environ.get("AUTH0_DOMAIN", "example.auth0.com")
        + "/v2/logout?"
        + urlencode(
            {
                "returnTo": url_for("home", _external=True),
                "client_id": os.environ.get("AUTH0_CLIENT_ID", ""),
            },
            quote_via=quote_plus,
        )
    )


@app.get("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8000)))
