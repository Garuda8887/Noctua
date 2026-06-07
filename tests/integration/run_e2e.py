import subprocess
import os
import time

def run(cmd):
    print(f"Running: {cmd}")
    res = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"FAIL: Command '{cmd}' failed.")
        print(res.stderr)
        exit(1)
    return res.stdout

def main():
    if os.path.exists("noctua.db"):
        os.remove("noctua.db")
    print("Database cleared.")
    
    run("python tests/integration/generate_massive_xml.py")
    
    with open("tests/fixtures/empty.xml", "w") as f:
        f.write("<?xml version=\"1.0\"?><nmaprun></nmaprun>")
        
    print("--- Running UPDATE ---")
    run("noctua update")
    
    print("--- Running EMPTY IMPORT ---")
    run("noctua import tests/fixtures/empty.xml")
    
    print("--- Running MASSIVE IMPORT (500 Hosts) ---")
    start = time.time()
    run("noctua import tests/fixtures/massive_scan.xml")
    end = time.time()
    print(f"Massive import took {end - start:.2f} seconds.")
    
    print("--- Running MAP ---")
    run("noctua map")
    
    print("--- Running DEEPSCAN ---")
    run("noctua deepscan")
    
    print("--- Running NARRATIVE (LLM Chunking) ---")
    run("noctua narrative")
    
    print("--- Running REPORT ---")
    run("noctua report --output report.html")
    
    if not os.path.exists("report.html"):
        print("FAIL: report.html not generated.")
        exit(1)
        
    with open("report.html", "r", encoding="utf-8") as f:
        content = f.read()
        # Assertions
        if content.count("host-section") < 500:
            print("FAIL: Report does not reflect 500 hosts.")
            exit(1)
        if "verified-default-creds" not in content:
            print("FAIL: Deepscan verified credentials not in report.")
            exit(1)
            
    print("SUCCESS: All E2E stress tests passed flawlessly.")

if __name__ == "__main__":
    main()
