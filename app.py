import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from flask import Flask, render_template, request, jsonify, session, redirect, url_for

try:
    from flask_limiter import Limiter
    from flask_limiter.util import get_remote_address
    LIMITER_AVAILABLE = True
except ImportError:
    LIMITER_AVAILABLE = False
    print("[WARN] flask_limiter not available")

from database import (
    create_user, verify_password, get_user,
    mark_enrolled, log_auth_attempt, get_auth_history,
    is_locked_out, get_lockout_remaining
)

from model.enroll import enroll_user, authenticate_user, user_exists, update_profile, get_profile_status

app = Flask(__name__)
app.secret_key = "secret-key"


# ===== Rate limiter =====
if LIMITER_AVAILABLE:
    limiter = Limiter(app=app, key_func=get_remote_address)
else:
    class DummyLimiter:
        def limit(self, *args, **kwargs):
            def wrapper(f): return f
            return wrapper
    limiter = DummyLimiter()


# ===== Pages =====
@app.route("/")
def index():
    return render_template("index.html")

@app.route("/register")
def register_page():
    return render_template("register.html")

@app.route("/login")
def login_page():
    return render_template("login.html")

@app.route("/dashboard")
def dashboard():
    if not session.get("authenticated"):
        return redirect("/login")
    return render_template("dashboard.html")


# ===== API =====

@app.route("/api/check-username", methods=["POST"])
def api_check_username():
    data = request.get_json()
    username = (data.get("username") or "").strip()

    if not username or len(username) < 3:
        return jsonify({"available": False, "message": "Username too short"})

    exists = get_user(username) is not None or user_exists(username)

    return jsonify({
        "available": not exists,
        "message": "Username available" if not exists else "Username already taken"
    })


# 🔥 FIXED REGISTER ROUTE
@app.route("/api/register", methods=["POST"])
@limiter.limit("5 per hour")
def api_register():
    data = request.get_json()

    username = data.get("username", "").strip()
    password = data.get("password", "")
    samples  = data.get("samples", [])

    if not username or len(username) < 3:
        return jsonify({"success": False, "message": "Invalid username"})

    if not password or len(password) < 4:
        return jsonify({"success": False, "message": "Invalid password"})

    if len(samples) < 5:
        return jsonify({"success": False, "message": "Need more samples"})

    ok, msg = create_user(username, password)
    if not ok:
        return jsonify({"success": False, "message": msg})

    result = enroll_user(username, samples)

    if not result["success"]:
        return jsonify(result)

    mark_enrolled(username, len(samples))

    return jsonify({
        "success": True,
        "message": "Registered successfully"
    })


@app.route("/api/login", methods=["POST"])
@limiter.limit("10 per minute")
def api_login():
    data = request.get_json()

    username = data.get("username", "").strip()
    password = data.get("password", "")
    timing   = data.get("timing", {})

    if is_locked_out(username):
        secs = get_lockout_remaining(username)
        return jsonify({"success": False, "message": f"Locked out {secs}s"})

    if not verify_password(username, password):
        log_auth_attempt(username, False, 0)
        return jsonify({"success": False, "message": "Wrong password"})

    if not user_exists(username):
        return jsonify({"success": False, "message": "Not enrolled"})

    result = authenticate_user(username, timing)
    log_auth_attempt(username, result["authenticated"], result["confidence"])

    if result["authenticated"]:
        session["user"] = username
        session["authenticated"] = True
        session["confidence"] = result["confidence"]

        update_profile(username, timing)

        return jsonify({
            "success": True,
            "confidence": result["confidence"]
        })

    return jsonify({"success": False, "message": result["message"]})


@app.route("/api/history")
def api_history():
    if not session.get("authenticated"):
        return jsonify({"error": "Unauthorized"}), 401

    history = get_auth_history(session["user"])
    return jsonify({"history": history})


@app.route("/api/status")
def api_status():
    if not session.get("authenticated"):
        return jsonify({"error": "Unauthorized"}), 401

    return jsonify(get_profile_status(session["user"]))


@app.route("/api/me")
def api_me():
    if not session.get("authenticated"):
        return jsonify({"authenticated": False})

    return jsonify({
        "authenticated": True,
        "username": session["user"],
        "confidence": session.get("confidence", 0)
    })


@app.route("/api/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"success": True})


if __name__ == "__main__":
    print("\nKeyAuth running on http://localhost:5000\n")
    app.run(debug=True)