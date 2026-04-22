import requests
from datetime import datetime
import pandas as pd

# Define target URL and identifier for output
url = "https://www.abc.net.au"
url_name = "abc.net.au"
g_list = []

# Perform a fixed number of HTTP GET requests
for i in range(3):
    # Record timestamp and metadata for each request
    dict = {}
    now = datetime.now()
    timestamp = datetime.timestamp(now)
    dict["index"] = i
    dict["time"] = now
    dict["timestamp"] = timestamp
    g_list.append(dict)

    # Send HTTP GET request to the specified URL
    response = requests.get(url)

    # Raise an error if the request was unsuccessful
    response.raise_for_status()

# Save captured timing data to a CSV file
df = pd.DataFrame(g_list)
df.to_csv(f"Req_{url_name}_2.csv")
