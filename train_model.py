# train_model.py
import re
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split, GridSearchCV, cross_val_score
from sklearn.linear_model import LogisticRegression
from sklearn.svm import SVC
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import VotingClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, accuracy_score, confusion_matrix
import joblib

def extract_features(url):
    features = {}
    features['url_length'] = len(url)
    features['num_dots'] = url.count('.')
    features['num_digits'] = sum(c.isdigit() for c in url)
    features['num_special'] = sum(c in ['@', '-', '_', '?', '=', '&', '%'] for c in url)
    features['has_https'] = 1 if url.lower().startswith("https") else 0
    features['has_ip'] = 1 if re.match(r'http[s]?://\d+\.\d+\.\d+\.\d+', url) else 0
    features['suspicious_tld'] = 1 if any(tld in url for tld in ['.tk', '.ml', '.ga', '.cf', '.gq']) else 0
    return features

# --- Example dataset --- replace with a real dataset for production ---
data = {
    'url': [
        'http://paypal.com.security-login.tk',
        'https://google.com',
        'http://192.168.0.1/banking',
        'https://secure.amazon.com/login',
        'http://freemoney.ga',
        'https://github.com',
        'http://update-paypal.cf',
        'https://openai.com',
        'http://facebook-login.tk/verify',
        'https://bank.example.com.login.verify.co'
    ],
    'label': [1,0,1,0,1,0,1,0,1,1]
}
df = pd.DataFrame(data)
X = pd.DataFrame([extract_features(u) for u in df['url']])
y = df['label']

# Train/test split
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, random_state=42)

# Build estimator components
lr = LogisticRegression(max_iter=1000)
svc = SVC(probability=True)
dt = DecisionTreeClassifier(random_state=42)

# Voting ensemble
ensemble = VotingClassifier(estimators=[
    ('lr', lr),
    ('svc', svc),
    ('dt', dt)
], voting='soft')

# Use pipeline with scaler (SVC benefits from scaling)
pipeline = Pipeline([
    ('scaler', StandardScaler()),
    ('clf', ensemble)
])

# Grid for hyperparams (small example)
param_grid = {
    'clf__lr__C': [0.1, 1, 10],
    'clf__svc__C': [0.1, 1],
    'clf__dt__max_depth': [3, 6, None]
}

search = GridSearchCV(pipeline, param_grid, cv=3, n_jobs=-1, verbose=1)
search.fit(X_train, y_train)

print("Best params:", search.best_params_)
best = search.best_estimator_

# Cross-val on combined training
cv_scores = cross_val_score(best, X_train, y_train, cv=5)
print("Cross-val scores:", cv_scores, "mean:", cv_scores.mean())

# Evaluate
y_pred = best.predict(X_test)
print("Accuracy:", accuracy_score(y_test, y_pred))
print(classification_report(y_test, y_pred))
print("Confusion matrix:\n", confusion_matrix(y_test, y_pred))

# Save model (this will create phishing_model.pkl)
joblib.dump(best, "phishing_model.pkl")
print("✅ Saved phishing_model.pkl")
