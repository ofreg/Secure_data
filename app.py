from flask import Flask, render_template, request, redirect, url_for, flash, send_file, session
import re, json, hashlib, os, random, secrets
from io import BytesIO
from PIL import Image, ImageDraw, ImageFont
from flask_mail import Mail, Message
from flask_dance.contrib.google import make_google_blueprint, google
import os
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv
load_dotenv()
app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY")

DATA_FILE = "users.json"
TWO_FA_CODES = {}

# --- Конфігурація Flask-Mail ---
app.config.update(
    MAIL_SERVER='smtp.gmail.com',
    MAIL_PORT=587,
    MAIL_USE_TLS=True,
    MAIL_USERNAME=os.getenv("MAIL_USERNAME"),
    MAIL_PASSWORD=os.getenv("MAIL_PASSWORD"),
)
mail = Mail(app)

# --- Робота з користувачами ---
def load_users():
    if not os.path.exists(DATA_FILE):
        return {}
    try:
        with open(DATA_FILE, "r", encoding="utf-8") as f:
            data = f.read().strip()
            if not data:
                return {}
            return json.loads(data)
    except json.JSONDecodeError:
        return {}

def save_users(users):
    with open(DATA_FILE, "w", encoding="utf-8") as f:
        json.dump(users, f, indent=4)

# --- Хешування та валідація паролю ---
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def validate_password(password):
    if len(password) < 8:
        return "Пароль має містити не менше 8 символів"
    if not re.search(r"[A-Z]", password):
        return "Додайте хоча б одну велику літеру"
    if not re.search(r"[a-z]", password):
        return "Додайте хоча б одну малу літеру"
    if not re.search(r"\d", password):
        return "Додайте хоча б одну цифру"
    if not re.search(r"[^A-Za-z0-9]", password):
        return "Додайте хоча б один спеціальний символ"
    return None

# --- CAPTCHA ---
def generate_captcha_text(length=5):
    chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return ''.join(random.choice(chars) for _ in range(length))

def generate_captcha_image(text):
    width, height = 150, 60
    image = Image.new("RGB", (width, height), (255, 255, 255))
    draw = ImageDraw.Draw(image)
    font = ImageFont.load_default()
    for i, char in enumerate(text):
        draw.text((10 + i*25, random.randint(5, 20)), char, fill=(0,0,0), font=font)
    for _ in range(30):
        x1 = random.randint(0, width)
        y1 = random.randint(0, height)
        draw.point((x1, y1), fill=(0,0,0))
    buf = BytesIO()
    image.save(buf, format='PNG')
    buf.seek(0)
    return buf

@app.route("/captcha.png")
def captcha_png():
    text = generate_captcha_text()
    session['captcha_text'] = text
    buf = generate_captcha_image(text)
    return send_file(buf, mimetype='image/png')


@app.route("/")
def home():
    return redirect(url_for("login"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        user_email = request.form["email"]
        captcha_answer = request.form.get("captcha_answer", "").upper()

        
        if captcha_answer != session.get("captcha_text", ""):
            flash("Невірна CAPTCHA. Спробуйте ще раз.")
            return redirect(url_for("register"))

        users = load_users()
        if username in users:
            flash("Користувач уже існує!")
            return redirect(url_for("register"))

        error = validate_password(password)
        if error:
            flash(error)
            return redirect(url_for("register"))

        
        activation_token = secrets.token_urlsafe(16)

        users[username] = {
            "password": hash_password(password),
            "email": user_email,
            "active": False,
            "token": activation_token,
            "2fa_enabled": False  
        }
        save_users(users)

        
        activation_link = url_for('activate', username=username, token=activation_token, _external=True)
        try:
            msg = Message("Активація акаунту", sender=app.config['MAIL_USERNAME'], recipients=[user_email])
            msg.body = f"Привіт {username}! Щоб активувати акаунт, перейдіть за посиланням:\n{activation_link}"
            mail.send(msg)
        except:
            print("Посилання для активації (тест):", activation_link)

        flash("Перевірте пошту для активації акаунту!")
        return redirect(url_for("login"))

    return render_template("register.html")

@app.route("/activate/<username>/<token>")
def activate(username, token):
    users = load_users()
    if username in users and users[username]["token"] == token:
        users[username]["active"] = True
        users[username]["token"] = ""
        save_users(users)
        flash("Акаунт активовано! Тепер можете увійти.")
        return redirect(url_for("login"))
    else:
        flash("Невірний або прострочений токен активації.")
        return redirect(url_for("register"))

ATTEMPT_LIMIT = 5
LOG_FILE = "login_logs.json"
ATTEMPTS_FILE = "login_attempts.json"
def load_logs():
    if not os.path.exists(LOG_FILE):
        return []
    try:
        with open(LOG_FILE, "r", encoding="utf-8") as f:
            data = f.read().strip()
            return json.loads(data) if data else []
    except json.JSONDecodeError:
        return []

def save_logs(logs):
    with open(LOG_FILE, "w", encoding="utf-8") as f:
        json.dump(logs, f, indent=4, ensure_ascii=False)

def log_login_attempt(username, result):
    logs = load_logs()
    logs.append({
        "username": username,
        "ip": request.remote_addr,
        "time": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "result": result
    })
    save_logs(logs)
    
def save_attempts(attempts): 
    with open(ATTEMPTS_FILE, "w", encoding="utf-8") as f:         
        json.dump(attempts, f, indent=4, ensure_ascii=False)
def load_attempts():
    if not os.path.exists(ATTEMPTS_FILE):
        return {}
    with open(ATTEMPTS_FILE, "r", encoding="utf-8") as f:
        return json.loads(f.read() or "{}")

FAILED_COUNTER = {}
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        ip = request.remote_addr

        users = load_users()
        attempts = load_attempts()

        if username not in attempts:
            attempts[username] = {"count": 0, "last_attempt": None}

        
        if username not in users:
            log_login_attempt(username, "FAILED (NO USER)")
            flash("Такого користувача не існує! Зареєструйтеся.")
            return redirect(url_for("register"))

        
        if attempts[username]["count"] >= ATTEMPT_LIMIT:
            log_login_attempt(username, "BLOCKED")
            flash(f"Заблоковано після {ATTEMPT_LIMIT} невдалих спроб! Спробуйте пізніше.")
            return redirect(url_for("login"))

       
        if users[username]["password"] == hash_password(password):
            if not users[username]["active"]:
                log_login_attempt(username, "FAILED (NOT ACTIVE)")
                flash("Акаунт не активовано. Перевірте пошту.")
                return redirect(url_for("login"))

        
            if users[username].get("2fa_enabled"):
                code_2fa = str(random.randint(100000, 999999))
                code_hash = hashlib.sha256(code_2fa.encode()).hexdigest()
                expires = datetime.now(timezone.utc) + timedelta(minutes=5)

                TWO_FA_CODES[username] = {
                    "hash": code_hash,
                    "expires": expires
                }

                session["2fa_user"] = username
                log_login_attempt(username, "2FA REQUIRED")

                try:
                    msg = Message(
                        "Ваш 2FA код",
                        sender=app.config['MAIL_USERNAME'],
                        recipients=[users[username]["email"]]
                    )
                    msg.body = f"Код для входу: {code_2fa}"
                    mail.send(msg)
                except:
                    print("2FA код (тест):", code_2fa)

                return redirect(url_for("two_factor"))

           
            attempts[username]["count"] = 0
            save_attempts(attempts)
            log_login_attempt(username, "SUCCESS")
            flash("Вхід успішний!")
            return redirect(url_for("profile", username=username))

        
        else:
            attempts[username]["count"] += 1
            attempts[username]["last_attempt"] = datetime.now(timezone.utc).isoformat()
            save_attempts(attempts)

            log_login_attempt(username, "FAILED")

            if attempts[username]["count"] >= ATTEMPT_LIMIT:
                log_login_attempt(username, "BLOCKED")

            flash(f"Невірний пароль! Спроба {attempts[username]['count']} з {ATTEMPT_LIMIT}")
            return redirect(url_for("login"))

    return render_template("login.html")


@app.route("/two_factor", methods=["GET", "POST"])
def two_factor():
    if request.method == "POST":
        code = request.form["code"]
        user = session.get("2fa_user")

        if not user or user not in TWO_FA_CODES:
            flash("2FA сесія недійсна")
            return redirect(url_for("login"))

        record = TWO_FA_CODES[user]

        if datetime.now(timezone.utc) > record["expires"]:
            del TWO_FA_CODES[user]
            flash("Термін дії 2FA коду минув")
            return redirect(url_for("login"))

        code_hash = hashlib.sha256(code.encode()).hexdigest()

        if code_hash == record["hash"]:
            del TWO_FA_CODES[user]
            session.pop("2fa_user")
            flash("✅ Вхід через 2FA успішний!")
            return redirect(url_for("profile", username=user))
        else:
            flash("Невірний 2FA код!")
            return redirect(url_for("two_factor"))

    return render_template("two_factor.html")


@app.route("/profile/<username>", methods=["GET", "POST"])
def profile(username):
    users = load_users()
    if username not in users:
        flash("Користувача не існує!")
        return redirect(url_for("login"))

    if request.method == "POST":
        enable_2fa = request.form.get("2fa") == "on"
        users[username]["2fa_enabled"] = enable_2fa
        save_users(users)
        flash(f"2FA {'увімкнено' if enable_2fa else 'вимкнено'}!")
        return redirect(url_for("profile", username=username))

    return render_template("profile.html", username=username, user=users[username])
# --- OAuth через Google ---
app.config["GOOGLE_OAUTH_CLIENT_ID"] = os.getenv("GOOGLE_OAUTH_CLIENT_ID")
app.config["GOOGLE_OAUTH_CLIENT_SECRET"] = os.getenv("GOOGLE_OAUTH_CLIENT_SECRET")

google_bp = make_google_blueprint(
    client_id=app.config["GOOGLE_OAUTH_CLIENT_ID"],
    client_secret=app.config["GOOGLE_OAUTH_CLIENT_SECRET"],
    scope=[
        "https://www.googleapis.com/auth/userinfo.email",
        "https://www.googleapis.com/auth/userinfo.profile",
        "openid"
    ],
    redirect_to="google_login"
)

app.register_blueprint(google_bp, url_prefix="/login")
os.environ['OAUTHLIB_INSECURE_TRANSPORT'] = '1'
@app.route("/google_login")
def google_login():
    if not google.authorized:
        return redirect(url_for("google.login"))
    resp = google.get("/oauth2/v2/userinfo")
    user_info = resp.json()
    email = user_info["email"]
    name = user_info.get("name", email.split("@")[0])

    users = load_users()
    if name not in users:
        users[name] = {
            "email": email,
            "password": "",
            "active": True,
            "token": "",
            "2fa_enabled": False
        }
        save_users(users)

    flash(f"✅ Вхід через Google успішний! Привіт, {name}")
    return redirect(url_for("profile", username=name))



# --- Відновлення паролю ---
RESET_TOKENS = {}  

@app.route("/forgot_password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form["email"]
        users = load_users()

    
        username = next((u for u, d in users.items() if d["email"] == email), None)
        if not username:
            flash("Користувача з такою поштою не знайдено!")
            return redirect(url_for("forgot_password"))

        
        token = secrets.token_urlsafe(16)
        expires = datetime.now(timezone.utc) + timedelta(minutes=15)
        RESET_TOKENS[token] = {"username": username, "expires": expires}

        
        reset_link = url_for("reset_password", token=token, _external=True)
        try:
            msg = Message("Відновлення паролю", sender=app.config['MAIL_USERNAME'], recipients=[email])
            msg.body = f"Привіт, {username}! Для відновлення паролю перейдіть за посиланням (дійсне 15 хв):\n{reset_link}"
            mail.send(msg)
        except:
            print("Посилання для скидання (тест):", reset_link)

        flash("Лист для відновлення паролю відправлено на пошту!")
        return redirect(url_for("login"))

    return render_template("forgot_password.html")

@app.route("/reset_password/<token>", methods=["GET", "POST"])
def reset_password(token):
    if token not in RESET_TOKENS:
        flash("Невірний або прострочений токен!")
        return redirect(url_for("login"))

    data = RESET_TOKENS[token]
    if datetime.now(timezone.utc) > data["expires"]:
        del RESET_TOKENS[token]
        flash("Термін дії токена минув!")
        return redirect(url_for("login"))

    if request.method == "POST":
        new_password = request.form["password"]
        error = validate_password(new_password)
        if error:
            flash(error)
            return redirect(url_for("reset_password", token=token))

        users = load_users()
        username = data["username"]
        users[username]["password"] = hash_password(new_password)
        save_users(users)
        del RESET_TOKENS[token]

        flash("Пароль успішно змінено! Увійдіть із новим паролем.")
        return redirect(url_for("login"))

    return render_template("reset_password.html")

if __name__ == "__main__":
    app.run(debug=True)
