import time
from flask import Flask, request, session, Response, render_template
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from threading import Lock
import bleach
import os


app = Flask(__name__)
app.config['SECRET_KEY'] = os.urandom(24)
app.config["SESSION_COOKIE_SAMESITE"] = "None"
app.config["SESSION_COOKIE_SECURE"] = True

bot_lock = Lock()


@app.route('/')
def index():
    if not 'file' in session:
        session['file'] = ('text/plain', 'Hello, world!')

    content_type, content = session['file']
    return render_template('index.html', content_type=content_type, content=content)


@app.route('/save', methods=['POST'])
def save_file():
    content_type = request.headers.get('Content-Type')
    if not content_type:
        return 'Content-Type header is missing!', 400
    session['file'] = (content_type, request.data.decode("utf-8"))
    return 'File uploaded successfully!'


@app.route('/view')
def view_file():
    if 'file' not in session:
        return 'No file uploaded!', 400
    content_type, content = session['file']
    content = bleach.clean(content)
    return Response(content, content_type=content_type)


@app.route("/bot", methods=['POST'])
def bot():
    url = request.form.get("url")
    if not url:
        return 'URL is missing!', 400
    if not url.startswith("http://") and not url.startswith("https://"):
        return 'Invalid URL!', 400
    if not bot_lock.acquire(blocking=False):
        return 'Bot is already active!', 400

    try:
        print("Starting bot...")
        chrome_options = Options()
        chrome_options.add_argument('--headless')
        chrome_options.add_argument('--no-sandbox')
        chrome_options.add_argument('--disable-dev-shm-usage')
        chrome_options.add_argument('--disable-extensions')
        chrome_options.add_argument('--disable-gpu')
        chrome_options.add_argument('--disable-software-rasterizer')
        chrome_options.add_argument('--js-flags=--noexpose_wasm,--jitless')

        driver = webdriver.Chrome(options=chrome_options)

        print("Setting flag cookie...")
        driver.get("http://localhost:5000")
        driver.add_cookie({"name": "flag", "value": os.getenv("FLAG")})

        print(f"Navigating to {url}...")
        driver.get(url)
        time.sleep(3)

        print("Bot completed successfully.")
        return 'Bot completed successfully!'
    finally:
        driver.quit()
        bot_lock.release()


if __name__ == '__main__':
    app.run(debug=True)
