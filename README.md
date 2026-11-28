# PhishGuard
pip install -r requirements.txt
python train.py                  # domain-based split + tuning + 5-fold CV (recommended)
python train.py --split random   # plain random split, for comparison in your report
python train.py --no-tune        # quicker run
streamlit run app.py
Outputs (outputs/): metrics.csv, roc_curves.png, confusion_*.png, feature_importance.png, phishguard_model.joblib
