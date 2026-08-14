import streamlit as st
import re
import random
import string

st.set_page_config(page_title="Password Strength Analyzer", page_icon="🔐", layout="centered")

st.markdown("""
<style>
.stApp {
    background: linear-gradient(135deg, #0f172a, #1e293b);
    color: white;
}
.main-box {
    background: rgba(255,255,255,0.05);
    padding: 25px;
    border-radius: 15px;
    border: 1px solid rgba(255,255,255,0.1);
}
h1 {
    text-align: center;
    color: #38bdf8;
}
.stButton > button {
    width: 100%;
    border-radius: 10px;
    height: 45px;
    background-color: #2563eb;
    color: white;
    font-weight: bold;
}
.stButton > button:hover {
    background-color: #1d4ed8;
}
</style>
""", unsafe_allow_html=True)

COMMON_PASSWORDS = {
    "password", "123456", "12345678", "qwerty", "abc123", "password123"
}

def analyze(password):
    score = 0
    checks = []

    length = len(password) >= 8
    upper = bool(re.search(r"[A-Z]", password))
    lower = bool(re.search(r"[a-z]", password))
    number = bool(re.search(r"\\d", password))
    special = bool(re.search(r"[!@#$%^&*(),.?":{}|<>]", password))
    common = password.lower() not in COMMON_PASSWORDS

    for condition in [length, upper, lower, number, special, common]:
        if condition:
            score += 1

    checks = [
        ("Length (8+ characters)", length),
        ("Uppercase letter", upper),
        ("Lowercase letter", lower),
        ("Number", number),
        ("Special character", special),
        ("Not a common password", common),
    ]

    if score <= 2:
        strength = "Weak"
        color = "#ef4444"
    elif score <= 4:
        strength = "Medium"
        color = "#f59e0b"
    elif score == 5:
        strength = "Strong"
        color = "#22c55e"
    else:
        strength = "Very Strong"
        color = "#10b981"

    return score, strength, color, checks

def generate_password(length=14):
    chars = string.ascii_letters + string.digits + "!@#$%^&*()"
    return "".join(random.choice(chars) for _ in range(length))

st.markdown('<div class="main-box">', unsafe_allow_html=True)

st.title("🔐 Password Strength Analyzer")
st.write("Analyze password security and generate a stronger password instantly.")

password = st.text_input("Enter your password", type="password")

if st.button("Analyze Password"):
    if password:
        score, strength, color, checks = analyze(password)

        st.markdown(f"<h3 style='color:{color}'>Strength: {strength}</h3>", unsafe_allow_html=True)
        st.progress(score / 6)
        st.write(f"**Security Score:** {score}/6")

        st.subheader("Security Checklist")
        for label, status in checks:
            if status:
                st.success(f"{label} — Pass")
            else:
                st.error(f"{label} — Fail")

        st.subheader("Suggestions")
        if score == 6:
            st.success("Excellent! Your password is highly secure.")
        else:
            if not checks[0][1]:
                st.write("- Increase the password length to at least 8 characters.")
            if not checks[1][1]:
                st.write("- Add at least one uppercase letter.")
            if not checks[2][1]:
                st.write("- Add at least one lowercase letter.")
            if not checks[3][1]:
                st.write("- Add at least one number.")
            if not checks[4][1]:
                st.write("- Add at least one special character (!@#$%^&*).")
            if not checks[5][1]:
                st.write("- Avoid using common passwords.")

st.markdown("---")

if st.button("Generate Strong Password"):
    strong_password = generate_password()
    st.code(strong_password)
    st.success("Strong password generated successfully!")

st.markdown('</div>', unsafe_allow_html=True)