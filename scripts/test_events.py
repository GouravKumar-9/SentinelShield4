import requests

res = requests.post("http://localhost:8000/api/v1/auth/login", json={"username": "analyst", "password": "Analyst@1234!"})
if res.status_code == 200:
    token = res.json().get("access_token")
    r = requests.get("http://localhost:8000/api/v1/events?page=1&page_size=20", headers={"Authorization": f"Bearer {token}"})
    print("Status:", r.status_code)
    print("Body:", r.text[:500])
else:
    print("Login failed", res.status_code, res.text)
