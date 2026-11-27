"""Start the Secure Shared Drive:  python run.py   ->  http://127.0.0.1:5050"""
import os

from sdrive import create_app

app = create_app()

if __name__ == "__main__":
    app.run(host=os.environ.get("SDRIVE_HOST", "127.0.0.1"),
            port=int(os.environ.get("SDRIVE_PORT", "5050")), debug=False)
