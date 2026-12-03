from flask import Flask, render_template, request, redirect, session, flash
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timedelta
import secrets
import smtplib
import os

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "development-key-change-before-deployment")
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///secure_login.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)
db = SQLAlchemy(app)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(255), nullable=False)

def send_otp(email, otp):
    sender = os.environ.get("EMAIL_ADDRESS")
    password = os.environ.get("EMAIL_PASSWORD")
    if not sender or not password:
        print(f"Development OTP for {email}: {otp}")
        return True
    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(sender, password)
            message = f"Subject: Your Login OTP\n\nYour OTP is {otp}. It expires in 5 minutes."
            server.sendmail(sender, email, message)
        return True
    except Exception:
        return False

@app.route("/")
def home():
    return redirect("/login")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        if len(username) < 3 or len(password) < 8:
            flash("Username must have at least 3 characters and password at least 8 characters.")
            return redirect("/register")
        if User.query.filter_by(username=username).first() or User.query.filter_by(email=email).first():
            flash("Username or email already exists.")
            return redirect("/register")
        user = User(username=username, email=email, password=generate_password_hash(password))
        db.session.add(user)
        db.session.commit()
        flash("Registration successful. Please login.")
        return redirect("/login")
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        user = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password, password):
            otp = str(secrets.randbelow(900000) + 100000)
            if not send_otp(user.email, otp):
                flash("Unable to send OTP. Please try again.")
                return redirect("/login")
            session.clear()
            session.permanent = True
            session["pending_user"] = user.id
            session["otp"] = otp
            session["otp_expiry"] = (datetime.utcnow() + timedelta(minutes=5)).timestamp()
            session["otp_attempts"] = 0
            return redirect("/verify")
        flash("Invalid username or password.")
    return render_template("login.html")

@app.route("/verify", methods=["GET", "POST"])
def verify():
    if "pending_user" not in session:
        return redirect("/login")
    if request.method == "POST":
        entered_otp = request.form["otp"].strip()
        if datetime.utcnow().timestamp() > session.get("otp_expiry", 0):
            session.clear()
            flash("OTP expired. Please login again.")
            return redirect("/login")
        if entered_otp == session.get("otp"):
            user = db.session.get(User, session["pending_user"])
            if not user:
                session.clear()
                return redirect("/login")
            session.clear()
            session.permanent = True
            session["user_id"] = user.id
            return redirect("/dashboard")
        session["otp_attempts"] = session.get("otp_attempts", 0) + 1
        if session["otp_attempts"] >= 3:
            session.clear()
            flash("Too many incorrect OTP attempts. Please login again.")
            return redirect("/login")
        flash(f"Invalid OTP. {3 - session['otp_attempts']} attempts remaining.")
    return render_template("verify_otp.html")

@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect("/login")
    user = db.session.get(User, session["user_id"])
    if not user:
        session.clear()
        return redirect("/login")
    return render_template("dashboard.html", user=user)

@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.")
    return redirect("/login")

with app.app_context():
    db.create_all()

if __name__ == "__main__":
    app.run(debug=True)