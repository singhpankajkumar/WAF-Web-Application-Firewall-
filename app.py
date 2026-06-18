from fastapi import FastAPI

app = FastAPI()

@app.get("/")
def home():
    return {"message": "Backend running"}

@app.get("/test")
def test(q: str = ""):
    return {"query": q}