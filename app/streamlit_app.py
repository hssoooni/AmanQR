"""
AmanQR - Streamlit Web Interface
A free tool to check QR codes for malicious content.
"""
import streamlit as st
import cv2
import numpy as np
from PIL import Image
import io
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.qr_decoder import decode_qr
from src.decision_engine import decide


# ============================================================
# Page config
# ============================================================
st.set_page_config(
    page_title="AmanQR - QR Safety Check",
    page_icon="shield",
    layout="centered",
    initial_sidebar_state="expanded",
)

# ============================================================
# Custom CSS
# ============================================================
st.markdown("""
    <style>
    .main-header { text-align: center; padding: 1rem 0; }
    .main-header h1 { color: #1E88E5; font-size: 2.5rem; margin-bottom: 0.5rem; }
    .main-header p { color: #555; font-size: 1.1rem; }
    .result-box { padding: 2rem; border-radius: 15px; text-align: center; margin: 1.5rem 0; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }
    .result-benign { background: linear-gradient(135deg, #d4edda 0%, #c3e6cb 100%); border: 3px solid #28a745; }
    .result-suspicious { background: linear-gradient(135deg, #fff3cd 0%, #ffeaa7 100%); border: 3px solid #ffc107; }
    .result-malicious { background: linear-gradient(135deg, #f8d7da 0%, #f5c6cb 100%); border: 3px solid #dc3545; }
    .result-box h2 { font-size: 2rem; margin: 0.5rem 0; }
    .result-box p { font-size: 1.1rem; margin: 0.3rem 0; }
    </style>
""", unsafe_allow_html=True)


# ============================================================
# Header
# ============================================================
st.markdown("""
    <div class="main-header">
        <h1>AmanQR</h1>
        <p>أداة مجانية للتحقق من أمان أكواد QR</p>
        <p><i>Free QR Code Safety Checker</i></p>
    </div>
""", unsafe_allow_html=True)


# ============================================================
# Sidebar
# ============================================================
with st.sidebar:
    st.header("About AmanQR")
    st.markdown("""
    **AmanQR** analyzes QR codes and their embedded URLs to detect:

    - Phishing attacks
    - Malicious domains
    - Homograph attacks (Cyrillic/Greek)
    - Malware & IoT binaries
    - Suspicious patterns

    ---

    ### Privacy
    - Your images are **NOT stored**
    - Analysis happens **in real-time**
    - No data is logged

    ---

    ### Disclaimer
    This tool is **advisory**. Always verify sensitive QR codes manually.
    """)
    st.markdown("---")
    st.caption("v1.0 | Free & Open Source")


# ============================================================
# Main content — Upload
# ============================================================
st.markdown("### Upload a QR Code Image")
st.markdown("ارفع صورة كود QR للتحقق منها")

uploaded_file = st.file_uploader(
    "Choose a QR code image...",
    type=["png", "jpg", "jpeg", "webp"],
)

# ============================================================
# Process
# ============================================================
if uploaded_file is not None:
    # Load image
    image_bytes = uploaded_file.read()
    pil_image = Image.open(io.BytesIO(image_bytes)).convert("RGB")
    img_array = np.array(pil_image)

    col1, col2 = st.columns([1, 1])
    with col1:
        st.image(pil_image, caption="Uploaded QR Code", use_container_width=True)

    # Decode QR
    with st.spinner("Analyzing..."):
        rgb_for_decoder = cv2.cvtColor(img_array, cv2.COLOR_RGB2BGR)
        decoded_url = decode_qr(rgb_for_decoder)
        result = decide(decoded_url)

    # Display result
    with col2:
        st.markdown("### Result")

        if result["verdict"] == "ERROR":
            st.warning("Could not decode QR code")
            st.info("Please ensure the image is clear and contains a valid QR code.")
        else:
            css_class = f"result-{result['verdict'].lower().split()[-1]}"
            if "MALICIOUS" in result['verdict']:
                css_class = "result-malicious"
            elif "SUSPICIOUS" in result['verdict']:
                css_class = "result-suspicious"
            else:
                css_class = "result-benign"

            st.markdown(f"""
                <div class="result-box {css_class}">
                    <h2>{result['emoji']} {result['verdict']}</h2>
                    <p><b>Confidence:</b> {result['confidence']:.0f}%</p>
                    <p><b>Threat Score:</b> {result['score']:.0f}/100</p>
                </div>
            """, unsafe_allow_html=True)

    # Show details
    if result["verdict"] != "ERROR":
        st.markdown("---")
        st.markdown("### Decoded URL")
        st.code(result.get('url', ''), language=None)

        # Threat classification
        threat = result.get('threat_info', {})
        if threat and threat.get('attack_type') not in ('NO_THREAT', 'UNKNOWN', None):
            st.markdown("---")
            st.markdown("### Attack Classification")

            c1, c2 = st.columns(2)
            with c1:
                st.markdown(f"#### {threat.get('icon', '?')} {threat.get('attack_type', 'UNKNOWN')}")
                st.markdown(f"**{threat.get('attack_type_ar', '')}**")

            with c2:
                severity = threat.get('severity', 'N/A')
                severity_ar = threat.get('severity_ar', '')
                if severity == 'CRITICAL':
                    st.error(f"**Severity: {severity}**\n\n{severity_ar}")
                elif severity == 'HIGH':
                    st.warning(f"**Severity: {severity}**\n\n{severity_ar}")
                elif severity == 'MEDIUM':
                    st.info(f"**Severity: {severity}**\n\n{severity_ar}")
                else:
                    st.success(f"**Severity: {severity}**\n\n{severity_ar}")

            if threat.get('explanation'):
                st.markdown("**Explanation:**")
                st.markdown(f"*{threat.get('explanation', '')}*")
                st.markdown(f"*{threat.get('explanation_ar', '')}*")

            if threat.get('indicators'):
                st.markdown("**Attack Indicators:**")
                for ind in threat['indicators']:
                    st.markdown(f"- {ind}")

        # Detection reasons
        st.markdown("---")
        st.markdown("### Detection Reasons")
        for reason in result.get('reasons', []):
            clean_reason = str(reason).strip()
            if clean_reason:
                st.markdown(f"- {clean_reason}")
        
        # ============================================================
        # DYNAMIC ANALYSIS (if available)
        # ============================================================
        if result.get('dynamic_used'):
            st.markdown("---")
            st.markdown("### Dynamic Analysis")
            
            dynamic_score = result.get('dynamic_score', 0)
            dynamic_indicators = result.get('dynamic_indicators', [])
            
            if dynamic_score > 0:
                st.warning(f"**Behavior Score:** {dynamic_score}/100")
            else:
                st.success(f"**Behavior Score:** {dynamic_score}/100")
            
            if dynamic_indicators:
                st.markdown("**Behavior Indicators:**")
                for ind in dynamic_indicators:
                    st.markdown(f"- {ind}")


# ============================================================
# Footer
# ============================================================
st.markdown("---")
st.markdown("""
    <div style="text-align: center; color: #888; font-size: 0.9rem;">
    <p><b>AmanQR</b> - Free QR Code Safety Checker</p>
    <p>Made with love for the community</p>
    </div>
""", unsafe_allow_html=True)
