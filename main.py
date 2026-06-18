import os

# Start backend
os.system("start cmd /k cd backend && uvicorn app:app --port 8080")

# Start proxy
os.system("start cmd /k cd proxy && uvicorn server:app --port 8000")

# Start dashboard
os.system("start cmd /k streamlit run dashboard/dashboard.py")