from mitmproxy import http
import threading
import time
import uuid
import json
import requests

# In-memory "database" for the prototype
# Format: { "scan_id": {"status": "PENDING" | "SAFE" | "FRAUD", "report": ""} }
scan_results = {}

def run_ai_analysis(scan_id, url):
    """
    Calls the local FastAPI Agent to check URL safety.
    """
    try:
        # Give a small delay for UI effect
        time.sleep(1) 
        
        # Format URL as protocol://hostname/
        from urllib.parse import urlparse
        parsed = urlparse(url)
        
        # Extract hostname
        hostname = parsed.netloc or parsed.path.split('/')[0]
        
        # Get protocol or default to https
        protocol = parsed.scheme if parsed.scheme else 'https'
        
        # Build final URL: protocol://hostname/
        formatted_url = f"{protocol}://{hostname}/"
        
        # Using Port 8000 as per user's successfully tested environment
        api_url = "http://127.0.0.1:8000/api/check-url"
        response = requests.get(api_url, params={"url": formatted_url}, timeout=5)
        
        if response.status_code == 200:
            data = response.json()
            if data["risk"]:
                scan_results[scan_id] = {
                    "status": "FRAUD",
                    "report": f"ALERT: {data['message']}"
                }
            else:
                scan_results[scan_id] = {
                    "status": "SAFE",
                    "report": data["message"]
                }
        else:
            scan_results[scan_id] = {
                "status": "SAFE",
                "report": "Analysis Offline. Assuming Safe."
            }
            
    except Exception as e:
        print(f"API Error: {e}")
        scan_results[scan_id] = {
            "status": "SAFE",
            "report": "Analysis Error. Assuming Safe."
        }

class SentinelInterceptor:
    def request(self, flow: http.HTTPFlow):
        # 1. Handle API polling calls internally (do not let them go upstream)
        if "/sentinel-api/status/" in flow.request.path:
            scan_id = flow.request.path.split("/")[-1]
            result = scan_results.get(scan_id, {"status": "PENDING"})
            
            flow.response = http.Response.make(
                200,
                json.dumps(result),
                {"Content-Type": "application/json"}
            )
            return

        # 2. Ignore mitm.it special domain
        if "mitm.it" in flow.request.host:
             return

        # 3. Define the HTML for the "Waiting Room"
        # This page includes JS to poll the proxy for results
        scan_id = str(uuid.uuid4())
        
        loading_page = f"""
        <html>
        <head>
            <style>
                body {{ font-family: sans-serif; text-align: center; padding-top: 50px; }}
                .loader {{ border: 16px solid #f3f3f3; border-top: 16px solid #3498db; border-radius: 50%; width: 60px; height: 60px; animation: spin 2s linear infinite; margin: 0 auto; }}
                @keyframes spin {{ 0% {{ transform: rotate(0deg); }} 100% {{ transform: rotate(360deg); }} }}
                .proceed-btn {{ 
                    margin-top: 20px; 
                    padding: 10px 20px; 
                    background-color: #ff6b6b; 
                    color: white; 
                    border: none; 
                    border-radius: 5px; 
                    cursor: pointer; 
                    font-size: 14px;
                    display: none;
                }}
                .proceed-btn:hover {{ background-color: #ff5252; }}
            </style>
        </head>
        <body>
            <h1>SentinelNet Defense Grid</h1>
            <div class="loader"></div>
            <h2 id="msg">Analyzing Site Safety...</h2>
            <p>Target: {flow.request.pretty_url}</p>
            <div id="report" style="color: red; font-weight: bold;"></div>
            <button id="proceedBtn" class="proceed-btn" onclick="proceedAnyway()">⚠️ Proceed to Site Anyway</button>
            
            <script>
                let scanId = "{scan_id}";
                let targetUrl = "{flow.request.pretty_url}";
                
                function proceedAnyway() {{
                    // Get the text content (strips HTML) for the warning dialog
                    let reportText = document.getElementById("report").textContent || document.getElementById("report").innerText;
                    let warningMsg = "⚠️ WARNING ⚠️\\n\\nThis site has been flagged as dangerous!\\n\\n";
                    if (reportText.length > 200) {{
                        warningMsg += "Risk Details: See full report above\\n\\n";
                    }} else {{
                        warningMsg += "Risk: " + reportText + "\\n\\n";
                    }}
                    warningMsg += "Are you SURE you want to proceed?";
                    
                    if (confirm(warningMsg)) {{
                        let separator = targetUrl.includes("?") ? "&" : "?";
                        window.location.href = targetUrl + separator + "sentinel_verified=true";
                    }}
                }}
                
                let checkStatus = setInterval(function() {{
                    fetch("/sentinel-api/status/" + scanId)
                    .then(response => response.json())
                    .then(data => {{
                        if (data.status === "SAFE") {{
                            clearInterval(checkStatus);
                            document.getElementById("msg").innerText = "Site Verified. Redirecting...";
                            let separator = targetUrl.includes("?") ? "&" : "?";
                            window.location.href = targetUrl + separator + "sentinel_verified=true"; 
                        }} else if (data.status === "FRAUD") {{
                            clearInterval(checkStatus);
                            document.body.style.backgroundColor = "#ffe6e6";
                            document.querySelector(".loader").style.display = "none";
                            document.getElementById("msg").innerText = "ACCESS BLOCKED";
                            // Use innerHTML to render HTML content from API
                            document.getElementById("report").innerHTML = data.report;
                            document.getElementById("proceedBtn").style.display = "inline-block";
                        }}
                    }});
                }}, 1000);
            </script>
        </body>
        </html>
        """

        # 4. Check for bypass flag via raw URL string to be robust
        if "sentinel_verified=true" in flow.request.pretty_url:
            return

        # 5. Trigger the background Analysis (Non-blocking)
        scan_results[scan_id] = {"status": "PENDING", "report": ""}
        t = threading.Thread(target=run_ai_analysis, args=(scan_id, flow.request.pretty_url))
        t.start()

        # 6. Intercept the request and serve the Loading Page immediately
        flow.response = http.Response.make(
            200,  # Status code
            loading_page,  # Content
            {"Content-Type": "text/html"}  # Headers
        )

    def response(self, flow: http.HTTPFlow):
        pass

addons = [
    SentinelInterceptor()
]
