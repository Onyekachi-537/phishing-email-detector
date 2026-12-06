# Phishing Email Detector

## Overview

The Phishing Email Detector is an AI-powered cybersecurity tool built in Python that identifies phishing and scam emails using machine learning, natural language processing (NLP), and email security analysis. The system analyzes email content and sender information to classify emails as either phishing or legitimate while providing explainable indicators for its decisions.

## Privacy Problem Solved

Phishing attacks are one of the most common methods used to steal credentials, personal information, financial data, and access to online accounts. This project helps protect user privacy by detecting malicious emails before users disclose sensitive information, reducing the risk of identity theft, account compromise, financial fraud, and data breaches.

## Features

- Machine learning-based phishing detection
- TF-IDF text analysis of email subject and body content
- SPF and DKIM authentication checks
- Sender and Reply-To mismatch detection
- Detection of urgency and social-engineering language
- Credential-request phrase detection
- Generic greeting identification
- Explainable phishing indicators and risk scoring
- Training, evaluation, and detection pipeline included

## Dataset

The model was trained on a balanced dataset consisting of:

- 700 phishing emails
- 700 legitimate emails

Total dataset size: **1,400 emails**

## Technologies Used

- Python
- Scikit-learn
- Pandas
- NumPy
- Natural Language Processing (NLP)
- TF-IDF Vectorization
- Logistic Regression
- Random Forest

## Model Evaluation

The detector was evaluated using:

- Precision
- Recall
- F1 Score
- Confusion Matrix
- Cross-validation

## Real-World Testing Results

| Test Case | Verdict | Probability | Outcome |
|------------|----------|-------------|----------|
| Wells Fargo phishing spoof | PHISHING | 100.0% | Correct |
| Legitimate coworker email | LEGITIMATE | 0.0% | Correct |
| Coinbase cryptocurrency scam (obfuscated text) | LEGITIMATE | 13.9% | Missed |
| Fake PayPal billing alert | PHISHING | 99.2% | Correct |

## Key Findings

The detector successfully identified multiple real-world phishing attacks and correctly classified legitimate emails. During testing, the system uncovered a realistic evasion technique involving hidden Unicode and lookalike characters designed to bypass text-based filters.

This finding highlighted an important limitation and provided a clear path for future improvements.

## Future Improvements

- Unicode normalization
- Detection of zero-width characters
- Enhanced text preprocessing
- Additional email authentication signals
- Expanded phishing datasets
- Deep learning-based classification models

## Repository Contents

- Machine learning models
- Feature engineering logic
- Training pipeline
- Evaluation framework
- Detection engine
- Testing utilities
- Documentation and screenshots

## Intended Users

This project is designed for:

- Security Researchers
- SOC Analysts
- Email Security Engineers
- IT Administrators
- Privacy Professionals
- Cybersecurity Students
- Organizations seeking automated phishing detection

## License

MIT License

## Author

**Onyekachi W. Akurunwa**

Privacy Researcher | Cybersecurity Professional | Open Source Contributor



