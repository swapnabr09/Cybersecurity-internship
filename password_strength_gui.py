import tkinter as tk
from tkinter import ttk
import re
import random
import string

# Analyze password strength
def analyze_password():
    password = entry.get()
    score = 0
    feedback = []

    # Length
    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1
    else:
        feedback.append("Use at least 8 characters")

    # Uppercase
    if re.search(r"[A-Z]", password):
        score += 1
    else:
        feedback.append("Add an uppercase letter")

    # Lowercase
    if re.search(r"[a-z]", password):
        score += 1
    else:
        feedback.append("Add a lowercase letter")

    # Number
    if re.search(r"\d", password):
        score += 1
    else:
        feedback.append("Add a number")

    # Special character
    if re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        score += 2
    else:
        feedback.append("Add a special character")

    # Strength level
    if score <= 2:
        strength = "Weak"
        color = "red"
        progress["value"] = 25
    elif score <= 4:
        strength = "Medium"
        color = "orange"
        progress["value"] = 50
    elif score <= 6:
        strength = "Strong"
        color = "green"
        progress["value"] = 75
    else:
        strength = "Very Strong"
        color = "darkgreen"
        progress["value"] = 100

    result_label.config(
        text=f"Strength: {strength} ({score}/7)",
        fg=color
    )

    if feedback:
        suggestion_label.config(
            text="Suggestions:\\n" + "\\n".join(feedback)
        )
    else:
        suggestion_label.config(
            text="Excellent! Your password is secure."
        )

# Generate strong password
def generate_password():
    characters = (
        string.ascii_letters +
        string.digits +
        "!@#$%^&*()"
    )
    password = "".join(
        random.choice(characters)
        for _ in range(14)
    )
    entry.delete(0, tk.END)
    entry.insert(0, password)

# Create window
root = tk.Tk()
root.title("Password Strength Analyzer")
root.geometry("500x400")
root.config(bg="white")

# Title
title = tk.Label(
    root,
    text="Password Strength Analyzer",
    font=("Arial", 18, "bold"),
    bg="white"
)
title.pack(pady=15)

# Password entry
entry = tk.Entry(
    root,
    width=30,
    font=("Arial", 12),
    show="*"
)
entry.pack(pady=10)

# Show/Hide Password
show_var = tk.BooleanVar()

def toggle_password():
    if show_var.get():
        entry.config(show="")   # Show password
    else:
        entry.config(show="*")  # Hide password

show_checkbox = tk.Checkbutton(
    root,
    text="Show Password",
    variable=show_var,
    command=toggle_password,
    bg="white"
)
show_checkbox.pack()

# Analyze button
analyze_btn = tk.Button(
    root,
    text="Analyze Password",
    command=analyze_password,
    bg="#4CAF50",
    fg="white",
    font=("Arial", 11, "bold")
)
analyze_btn.pack(pady=10)

# Progress bar
progress = ttk.Progressbar(
    root,
    length=300,
    mode="determinate"
)
progress.pack(pady=10)

# Result label
result_label = tk.Label(
    root,
    text="Strength:",
    font=("Arial", 13, "bold"),
    bg="white"
)
result_label.pack(pady=5)

# Suggestions
suggestion_label = tk.Label(
    root,
    text="",
    bg="white",
    justify="left",
    font=("Arial", 10)
)
suggestion_label.pack(pady=10)

# Generate button
generate_btn = tk.Button(
    root,
    text="Generate Strong Password",
    command=generate_password,
    bg="#2196F3",
    fg="white",
    font=("Arial", 11, "bold")
)
generate_btn.pack(pady=10)

root.mainloop()