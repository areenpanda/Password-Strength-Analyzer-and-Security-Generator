# Password Strength Analyser & Secure Generator

## Description
Build a tool that scores password strength using real security heuristics and generates cryptographically secure passwords — the same logic used by LastPass and 1Password.

## Real-World Context
Password managers, login forms, and corporate IT departments run strength checks on every password. Understanding how they work is essential security knowledge.

## Skills Used
string manipulation, re (regex), secrets module, security heuristics

## Learning Objectives
1. Score password strength on a 0-100 scale
2. Check for common password patterns and dictionary words
3. Detect character variety (upper, lower, digits, symbols)
4. Generate cryptographically secure passwords
5. Estimate time-to-crack and display a rating

## How to Run
```bash
pip install string manipulation re (regex) secrets module security heuristics
python main.py
```

## Hints
1. re.search(r'[A-Z]', pwd) returns a match object (truthy) if uppercase exists
2. For crack time: years = seconds / (365.25 * 86400); use f-strings with .2e for scientific notation
3. secrets.choice(alphabet) is cryptographically safe; never use random.choice for security
4. To guarantee character types: build a list with one of each, fill the rest randomly, then shuffle

## Notes
My approach:

This project had 3 different parts that I did one by one. For the first part, score_password, I first mapped out each rule to a point system and built up a feedback system as a list so the caller could decide how to display the feedback. The scoring adds up with a cap to the results (between 0 and 100) so no edge case could produce a weird number.

Next, I tackled estimate_crack_time, where the math was already displayed: charset_size ** len(password)) / 1e9 gives seconds. The work that I had to do was the ladder, or the if/elif chain. I used math.log10 to express the bigger numbers as powers of 10 rather than have it print an insanely large number.

For generate_password, I had to work backwards slightly. If a random sample grabs only the full alphabet, you won't get numbers or symbols. So, I made sure it would pre-select at least one of each parameter, then it would pad to the target length. This made sure every rule set was met. Shuffling with secrets.SystemRandom prevents the guaranteed characters from appearing in the same position for each generated password.

What I learned:

re.search vs re.fullmatch: search finds a pattern anywhere in the string, fullmatch requires the entire string to match. Using fullmatch(r'[a-zA-Z]+', password) is a way to detect letters only passwords without a separate flag.

Scoring systems are arbitrary. The point values I chose (such as +15 for symbols vs +10 for digits) reflect a personal call, not a standard. Different password managers use different heuristics entirely.

Brute-force time estimates are optimistic because they assume an offline attack at 1 billion guesses per second. Reading up on it a bit more, it can be either faster or slower depending on the method

Questions that came up:

Is brute-force time even a useful metric? 
How should the scorer handle pass phrases?
What's the right way to store COMMON_PASSWORDS? 
