import uvicorn
import os
import sys

# Ensure project root is in sys.path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

if __name__ == "__main__":
    print("=" * 60)
    print("Starting ScamGuardAi Payment Risk Intelligence Platform...")
    print("API & Dashboard: http://127.0.0.1:8080")
    print("Swagger Docs:    http://127.0.0.1:8080/docs")
    print("=" * 60)
    uvicorn.run("api.app:app", host="127.0.0.1", port=8080, reload=True)
