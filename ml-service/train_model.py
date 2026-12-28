import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
import joblib
import os
import json

def load_data(filepath):
    print(f"Loading dataset from {filepath}...")
    df = pd.read_csv(filepath)
    X = df.drop('phishing', axis=1)
    y = df['phishing']
    return X, y

def train_and_evaluate_models(X_train, X_test, y_train, y_test):
    print("Training models...")
    
    # Logistic Regression Pipeline
    lr_pipeline = Pipeline([
        ('scaler', StandardScaler()),
        ('classifier', LogisticRegression(random_state=42))
    ])
    
    # Random Forest Pipeline
    rf_pipeline = Pipeline([
        ('scaler', StandardScaler()),
        ('classifier', RandomForestClassifier(n_estimators=100, random_state=42))
    ])
    
    models = {
        'Logistic Regression': lr_pipeline,
        'Random Forest': rf_pipeline
    }
    
    results = {}
    best_model = None
    best_f1 = 0
    best_name = ""
    
    for name, model in models.items():
        model.fit(X_train, y_train)
        y_pred = model.predict(X_test)
        
        acc = accuracy_score(y_test, y_pred)
        prec = precision_score(y_test, y_pred)
        rec = recall_score(y_test, y_pred)
        f1 = f1_score(y_test, y_pred)
        
        results[name] = {
            'accuracy': float(acc),
            'precision': float(prec),
            'recall': float(rec),
            'f1_score': float(f1)
        }
        
        print(f"\n{name} Results:")
        print(f"Accuracy: {acc:.4f}")
        print(f"Precision: {prec:.4f}")
        print(f"Recall: {rec:.4f}")
        print(f"F1 Score: {f1:.4f}")
        
        if f1 > best_f1:
            best_f1 = f1
            best_model = model
            best_name = name
            
    print(f"\nBest Model: {best_name} (F1: {best_f1:.4f})")
    return best_model, results

def save_model(model, X, results, output_path):
    print(f"\nSaving model to {output_path}...")
    
    # Save the model
    joblib.dump(model, output_path)
    
    # Save metadata
    metadata = {
        'features': list(X.columns),
        'metrics': results
    }
    
    metadata_path = output_path.replace('.pkl', '_metadata.json')
    with open(metadata_path, 'w') as f:
        json.dump(metadata, f, indent=4)
        
    print(f"Metadata saved to {metadata_path}")

if __name__ == "__main__":
    real_dataset_path = os.path.join('..', 'dataset', 'phishing_dataset_real.csv')
    synthetic_dataset_path = os.path.join('..', 'dataset', 'phishing_dataset.csv')
    
    dataset_path = real_dataset_path if os.path.exists(real_dataset_path) else synthetic_dataset_path
    model_path = 'model.pkl'
    
    X, y = load_data(dataset_path)
    
    # Basic data validation/imputation
    X.fillna(0, inplace=True)
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    
    best_model, all_results = train_and_evaluate_models(X_train, X_test, y_train, y_test)
    
    save_model(best_model, X, all_results, model_path)
    print("\nModel training pipeline complete!")
