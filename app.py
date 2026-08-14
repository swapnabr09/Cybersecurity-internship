import re
import random
import string

def analyze_password(password):
    score = 0
    feedback = []

    # Length
    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1
    else:
        feedback.append('Password should be at least 8 characters long.')

    # Uppercase
    if re.search(r'[A-Z]', password):
        score += 1
    else:
        feedback.append('Add at least one uppercase letter.')

    # Lowercase
    if re.search(r'[a-z]', password):
        score += 1
    else:
        feedback.append('Add at least one lowercase letter.')

    # Numbers
    if re.search(r'\d', password):
        score += 1
    else:
        feedback.append('Add at least one number.')

    # Special characters
    if re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        score += 2
    else:
        feedback.append('Add at least one special character.')

    # Determine strength
    if score <= 2:
        strength = 'Weak'
    elif score <= 4:
        strength = 'Medium'
    elif score <= 6:
        strength = 'Strong'
    else:
        strength = 'Very Strong'

    return strength, score, feedback

def generate_strong_password(length=14):
    characters = (
        string.ascii_letters +
        string.digits +
        '!@#$%^&*()'
    )
    return ''.join(random.choice(characters) for _ in range(length))

password = input('Enter a password: ')

strength, score, feedback = analyze_password(password)

print(f'\nStrength: {strength}')
print(f'Score: {score}/7')

if feedback:
    print('\nSuggestions:')
    for item in feedback:
        print('-', item)

print('\nSuggested strong password:')
print(generate_strong_password())