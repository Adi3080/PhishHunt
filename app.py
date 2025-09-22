from flask import Flask, render_template, request, redirect, url_for, flash
import os
from ml_model import analyze_url  # local module we'll add
from config import SECRET_KEY  # copy config_example.py -> config.py and fill secrets

app = Flask(__name__, static_folder="static", template_folder="templates")
app.secret_key = SECRET_KEY

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/check_url', methods=['POST'])
def check_url():
    url = request.form.get('url', '').strip()
    if not url:
        flash("Please enter a URL to check.", "warning")
        return redirect(url_for('home'))

    result = analyze_url(url)  # returns dict with final_result, reasons, details
    return render_template('result.html', url=url, result=result)

if __name__ == '__main__':
    # set host=0.0.0.0 for deployment; keep debug=False in production
    app.run(debug=True, host='0.0.0.0', port=int(os.environ.get("PORT", 5000)))
