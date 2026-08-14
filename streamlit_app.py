import streamlit as st
import re
import random
import string

# -----------------------------
# Load common passwords
# -----------------------------
try:
    with open("common_passwords.txt", "r") as f:
        common_passwords = set(line.strip().lower() for line in f)
except:
    common_passwords = set()

# -----------------------------
# Analyze password
# -----------------------------
def analyze_password(password):
    score = 0
    feedback = []

    checks = {
        "Length (8+ characters)": False,
        "Uppercase letter": False,
        "Lowercase letter": False,
        "Number": False,
        "Special character": False,
        "Not a common password": False
    }

    # Length
    if len(password) >= 12:
        score += 2
        checks["Length (8+ characters)"] = True
    elif len(password) >= 8:
        score += 1
        checks["Length (8+ characters)"] = True
    else:
        feedback.append("Use at least 8 characters.")

    # Uppercase
    if re.search(r"[A-Z]", password):
        score += 1
        checks["Uppercase letter"] = True
    else:
        feedback.append("Add at least one uppercase letter.")

    # Lowercase
    if re.search(r"[a-z]", password):
        score += 1
        checks["Lowercase letter"] = True
    else:
        feedback.append("Add at least one lowercase letter.")

    # Number
    if re.search(r"\\d", password):
        score += 1
        checks["Number"] = True
    else:
        feedback.append("Add at least one number.")

    # Special character
    if re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        score += 1
        checks["Special character"] = True
    else:
        feedback.append("Add at least one special character.")

    # Common password
    if password.lower() not in common_passwords:
        score += 1
        checks["Not a common password"] = True
    else:
        feedback.append("This is a common password. Choose a unique password.")

    # Strength
    if score <= 2:
        strength = "Weak"
    elif score <= 4:
        strength = "Medium"
    elif score <= 6:
        strength = "Strong"
    else:
        strength = "Very Strong"

    return strength, score, feedback, checks

# -----------------------------
# Generate strong password
# -----------------------------
def generate_password(length=14):
    chars = string.ascii_letters + string.digits + "!@#$%^&*()"
    return "".join(random.choice(chars) for _ in range(length))

# -----------------------------
# Streamlit UI
# -----------------------------
st.set_page_config(page_title="Password Strength Analyzer", page_icon="🔐")

st.title("🔐 Password Strength Analyzer")
st.write("Check password length, complexity, and uniqueness.")

password = st.text_input("Enter your password", type="password")

if st.button("Analyze Password"):
    if password:
        strength, score, feedback, checks = analyze_password(password)

        st.subheader("Analysis Result")
        st.progress(score / 7)

        if strength == "Weak":
            st.error(f"Strength: {strength}")
        elif strength == "Medium":
            st.warning(f"Strength: {strength}")
        else:
            st.success(f"Strength: {strength}")

        st.write(f"**Score:** {score}/7")

        st.subheader("Security Checklist")
        for item, passed in checks.items():
            if passed:
                st.success(f"{item}: Pass")
            else:
                st.error(f"{item}: Fail")

        if feedback:
            st.subheader("Suggestions")
            for f in feedback:
                st.write(f"- {f}")
    else:
        st.warning("Please enter a password.")

if st.button("Generate Strong Password"):
    st.code(generate_password())