
# Financial Fraud Detection System

<p align="center">
  <strong>An End-to-End Machine Learning and SQL Project for Detecting Suspicious Financial Transactions</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11+-blue?logo=python" />
  <img src="https://img.shields.io/badge/SQL-MySQL-orange?logo=mysql" />
  <img src="https://img.shields.io/badge/Machine%20Learning-XGBoost-green" />
  <img src="https://img.shields.io/badge/Explainability-SHAP-purple" />
  <img src="https://img.shields.io/badge/Dashboard-Streamlit-red?logo=streamlit" />
</p>

---

## Overview

Financial fraud detection is a challenging classification problem because fraudulent transactions represent only a small proportion of overall transaction activity.

This project develops an end-to-end fraud detection pipeline using **Python, MySQL, SQL, and machine learning** to identify suspicious financial transactions, evaluate different detection approaches, and explain model predictions.

The system combines SQL-based data preparation, supervised and unsupervised machine learning, model explainability, and an interactive Streamlit dashboard.

The project also compares two feature sets:

- **Full Feature Model:** Uses information available after a transaction, including updated account balances.
- **Real-Time Feature Model:** Uses features designed to be available before transaction completion.

The real-time model is the intended candidate for pre-transaction fraud detection.

## Key Features

- SQL-based data ingestion and feature engineering using MySQL.
- Time-based training, validation, and testing.
- Comparison of Logistic Regression, XGBoost, and Isolation Forest.
- Separate full and real-time feature sets.
- Fraud probability scoring and threshold selection.
- SHAP-based model explainability.
- Interactive Streamlit dashboard.
- Transaction exploration and fraud-risk analytics.
- Precision-recall and classification performance evaluation.

## Technology Stack

| Category | Technologies |
|---|---|
| Programming | Python |
| Database | MySQL |
| Query Language | SQL |
| Data Processing | Pandas, NumPy |
| Machine Learning | Scikit-learn, XGBoost |
| Unsupervised Learning | Isolation Forest |
| Explainable AI | SHAP |
| Visualization | Matplotlib, Plotly |
| Dashboard | Streamlit |
| Database Connectivity | SQLAlchemy, PyMySQL |

## System Architecture

```mermaid
flowchart TD
    A[PaySim Transaction Dataset] --> B[MySQL Database]
    B --> C[SQL Data Exploration]
    C --> D[SQL Feature Engineering]
    D --> E[Feature Table]
    E --> F[Time-Based Data Split]
    F --> G[Model Training]
    G --> H[Logistic Regression]
    G --> I[XGBoost]
    G --> J[Isolation Forest]
    H --> K[Model Evaluation]
    I --> K
    J --> K
    K --> L[Fraud Probability Scoring]
    L --> M[SHAP Explanations]
    L --> N[Streamlit Dashboard]
    M --> N
```

## Dataset

The project uses the PaySim synthetic financial transaction dataset.

The dataset contains simulated financial transactions with information such as:

- Transaction type
- Transaction amount
- Sender and receiver balances
- Transaction sequence
- Fraud labels

The target variable is `is_fraud`:

| Value | Meaning |
|---|---|
| 0 | Legitimate transaction |
| 1 | Fraudulent transaction |

The dataset is processed and stored in MySQL before feature extraction and model training.

## SQL and Feature Engineering

SQL is used to create the database structure, load transaction data, explore transaction patterns, and construct engineered features.

The SQL scripts are organised into four stages:

| File | Purpose |
|---|---|
| `01_create_tables.sql` | Database table creation |
| `02_load_data.sql` | Transaction data loading |
| `03_explore.sql` | Exploratory SQL queries |
| `04_feature_engineering.sql` | Feature construction |

The engineered features include:

- Transaction amount and transaction type.
- Sender and receiver balance information.
- Balance-related transaction errors.
- Transaction amount ratios.
- Previous transaction counts.
- Time since previous transactions.
- Account balance indicators.

These features provide the input variables for the machine learning models.

## Machine Learning Approach

Three machine learning approaches are evaluated.

### 1. Logistic Regression

Used as a supervised baseline model to establish a reference for fraud classification performance.

### 2. XGBoost

Used as the primary supervised learning approach to capture nonlinear relationships and interactions between transaction features.

### 3. Isolation Forest

Used as an unsupervised anomaly detection approach to identify unusual transaction patterns without relying on fraud labels during model fitting.

### Full vs Real-Time Feature Sets

Two separate feature configurations are evaluated.

**Full Feature Set**

Includes post-transaction information such as updated sender and receiver balances. It provides an experimental benchmark but is not suitable for genuine pre-transaction deployment.

**Real-Time Feature Set**

Uses features intended to be available before transaction completion. This is the more relevant feature configuration for a real-time fraud detection application.

## Model Evaluation

The dataset is split chronologically using the transaction `step` variable rather than a random split.

- Training: Step ≤ 500
- Validation: 500 < Step ≤ 600
- Testing: Step > 600

The validation set is used for threshold selection, while the test set is used for final evaluation.

### Evaluation Metrics

The models are evaluated using:

- Precision
- Recall
- Precision-Recall AUC
- ROC AUC
- False alarms
- Fraud transactions detected
- Fraud transactions missed

### Model Comparison

Results from the held-out test set:

| Model | PR-AUC | ROC-AUC | Precision | Recall | False Alarms |
|---|---:|---:|---:|---:|---:|
| Logistic Regression (Full) | 0.9985 | 0.9999 | 100% | 81.88% | 0 |
| XGBoost (Full) | 0.9996 | 1.0000 | 100% | 96.12% | 0 |
| Logistic Regression (Realtime) | 0.9215 | 0.9954 | 73.84% | 90.50% | 513 |
| XGBoost (Realtime) | 0.9953 | 0.9998 | 98.41% | 89.00% | 23 |
| Isolation Forest (Full) | 0.1480 | 0.7911 | 5.23% | 89.25% | 25,864 |

### Key Observations

- XGBoost achieved the strongest overall results among the evaluated models.
- The full XGBoost model detected 1,538 of 1,600 fraudulent test transactions.
- The real-time XGBoost model detected 1,424 of 1,600 fraudulent test transactions.
- The real-time XGBoost model achieved 98.41% precision with 89% recall and 23 false alarms.
- Isolation Forest demonstrated the trade-off between anomaly detection recall and false-positive volume.

**Important:** The full model uses post-transaction information. Its results should not be interpreted as evidence of pre-transaction detection performance. The reported metrics are experimental results on the selected historical test split, not production guarantees.

## Model Explainability

SHAP (SHapley Additive exPlanations) is used to understand the contribution of individual features to model predictions.

The project generates:

- Global feature importance visualizations.
- Feature contribution analysis for flagged transactions.
- Transaction-level explanations.

### SHAP Summary

![SHAP Summary](reports/shap_summary.png)

The saved SHAP summary visualizes the features influencing the full XGBoost model.

## Model Performance Visualization

The precision-recall curves compare the classification performance of the evaluated models.

![Precision Recall Curves](reports/pr_curves.png)

## Interactive Dashboard

The Streamlit dashboard provides an interface for exploring model results and suspicious transactions.

### Dashboard Modules

**1. Overview**
- Fraud detection summary.
- Transaction statistics.
- Key model performance indicators.

**2. Model Performance**
- Comparison of machine learning models.
- Precision, recall, and PR-AUC.
- Evaluation metrics.

**3. Fraud Analytics**
- Risk score distributions.
- Risk classification.
- Transaction amount analysis.
- Transaction type analysis.

**4. Transaction Explorer**
- Transaction-level investigation.
- Fraud score exploration.
- Suspicious transaction filtering.

**5. AI Explanations**
- SHAP-based feature contributions.
- Explanation of factors influencing model predictions.

## Project Structure

```text
financial-fraud-detection/
│
├── app.py
├── README.md
├── requirements.txt
├── .gitignore
│
├── data/
│   ├── flagged_transactions.csv
│   └── test_scored_transactions.csv
│
├── models/
│   ├── xgb_full.json
│   └── xgb_realtime.json
│
├── notebooks/
│
├── reports/
│   ├── explanations.csv
│   ├── metrics.csv
│   ├── pr_curves.png
│   └── shap_summary.png
│
├── sql/
│   ├── 01_create_tables.sql
│   ├── 02_load_data.sql
│   ├── 03_explore.sql
│   └── 04_feature_engineering.sql
│
└── src/
    ├── db.py
    ├── load_data.py
    ├── train_models.py
    ├── explain_flagged.py
    ├── test_db.py
    └── check_scores.py
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/saiteja1302-leo/financial-fraud-detection.git

cd financial-fraud-detection
```

### 2. Create a virtual environment

```bash
python3 -m venv venv

source venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure MySQL

Install and start MySQL.

Create a local `.env` file in the project root with your database configuration:

```env
DB_HOST=localhost
DB_PORT=3306
DB_USER=your_username
DB_PASSWORD=your_password
DB_NAME=paysim_fraud
```

Use your actual local database credentials. Never commit `.env` to GitHub.

### 5. Prepare the database

Execute the SQL scripts in the `sql/` directory in the appropriate order.

Ensure that the PaySim dataset is available locally and that the database feature table has been created successfully.

### 6. Train and evaluate models

```bash
python -m src.train_models
```

This generates trained model files, evaluation metrics, precision-recall curves, predictions, and SHAP-related outputs.

### 7. Launch the dashboard

```bash
python -m streamlit run app.py
```

## Limitations

- The full feature model includes post-transaction information and is not appropriate for pre-transaction deployment.
- The real-time feature model requires further validation under production-like conditions.
- Historical test performance does not guarantee future fraud detection performance.
- The current dashboard uses generated CSV artifacts rather than a continuously streaming transaction feed.
- Production deployment would require an API layer, monitoring, drift detection, alert management, and periodic model retraining.

## Future Improvements

- Implement a real-time transaction scoring API.
- Build a dedicated SQL fraud analytics layer.
- Add account-level behavioural monitoring.
- Implement rolling transaction velocity features.
- Introduce model drift monitoring.
- Automate model retraining and evaluation.
- Integrate real-time alerts and investigation workflows.
- Improve dashboard design and deployment.

## Author

**Sai Teja**

Mining Engineering | Machine Learning | Data Analytics

GitHub: [@saiteja1302-leo](https://github.com/saiteja1302-leo)

---

<p align="center">
  <strong>Built with Python, SQL, Machine Learning and Explainable AI.</strong>
</p>

