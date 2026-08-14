import streamlit as st
import re
import random
import string

st.title("Password Strength Analyzer")

password = st.text_input("Enter your password", type="password")

if st.button("Analyze Password"):
    score = 0

    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1

    if re.search(r"[A-Z]", password):
        score += 1
    if re.search(r"[a-z]", password):
        score += 1
    if re.search(r"\d", password):
        score += 1
    if re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        score += 2

    if score <= 2:
        st.error("Weak Password")
    elif score <= 4:
        st.warning("Medium Password")
    elif score <= 6:
        st.success("Strong Password")
    else:
        st.success("Very Strong Password")

if st.button("Generate Strong Password"):
    chars = string.ascii_letters + string.digits + "!@#$%^&*()"
    strong = "".join(random.choice(chars) for _ in range(14))
    st.code(strong)