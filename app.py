from flask import Flask, request, jsonify, send_file
from flask_cors import CORS
import joblib
import pandas as pd
import time

# Import your existing feature extraction modules
from address_features import extract_address_features
from html_features import extract_html_features
from domain_features import extract_domain_features

app = Flask(__name__)
CORS(app)  # Allows the HTML file to talk to this server



# Load models once at startup (not on every request)
print("[INFO] Loading MinMaxScaler and XGBoost model...")
scaler = joblib.load('minmax_scaler.pkl')
xgb_model = joblib.load('xgboost_phishing_model.pkl')
print("[INFO] Models loaded successfully.")

FEATURE_NAMES = [
    "having_IP_Address", "URL_Length", "Shortining_Service", "having_At_Symbol",
    "double_slash_redirecting", "Prefix_Suffix", "having_Sub_Domain", "SSLfinal_State",
    "Domain_registeration_length", "Favicon", "port", "HTTPS_token", "Request_URL",
    "URL_of_Anchor", "Links_in_tags", "SFH", "Submitting_to_email", "Abnormal_URL",
    "Redirect", "on_mouseover", "RightClick", "popUpWidnow", "Iframe", "age_of_domain",
    "DNSRecord", "web_traffic", "Page_Rank", "Google_Index", "Links_pointing_to_page",
    "Statistical_report"
]


def process_url_for_ml(raw_url):
    address_data = extract_address_features(raw_url)
    html_data = extract_html_features(raw_url)
    domain_data = extract_domain_features(raw_url)

    ordered_features = [
        address_data[0], address_data[1], address_data[2], address_data[3],
        address_data[4], address_data[5], address_data[6], address_data[8],
        domain_data[2],  html_data[10],   address_data[9], address_data[7],
        html_data[0],    html_data[1],    html_data[2],    html_data[3],
        html_data[4],    domain_data[3],  html_data[5],    html_data[6],
        html_data[7],    html_data[8],    html_data[9],    domain_data[0],
        domain_data[1],  domain_data[4],  domain_data[5],  domain_data[6],
        domain_data[7],  domain_data[8]
    ]
    return ordered_features


@app.route('/analyze', methods=['POST'])
    
def analyze():
    data = request.get_json()
    if not data or 'url' not in data:
        return jsonify({'error': 'No URL provided'}), 400

    url = data['url'].strip()
    if not url.startswith('http'):
        url = 'http://' + url

    try:
        start = time.time()

        # 1. Extract features using your existing modules
        features = process_url_for_ml(url)

        # 2. Build DataFrame with correct column names
        input_df = pd.DataFrame([features], columns=FEATURE_NAMES)

        # 3. Scale
        scaled_input = scaler.transform(input_df)
        scaled_df = pd.DataFrame(scaled_input, columns=FEATURE_NAMES)

        # 4. Predict
        prediction = xgb_model.predict(scaled_df)
        is_phishing = bool(prediction[0] == 0)

        elapsed = round(time.time() - start, 2)

        return jsonify({
            'isPhishing': is_phishing,
            'features': features,        # raw feature values (30 items)
            'url': url,
            'elapsed': elapsed
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/health', methods=['GET'])
def health():
    return jsonify({'status': 'ok'})


# route for serving the HTML file
@app.route('/')
def index():
    return send_file('phishing_detector.html')


if __name__ == '__main__':
    app.run(debug=True, port=5000)
