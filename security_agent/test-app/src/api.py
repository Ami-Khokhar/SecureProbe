"""API endpoint handlers - intentionally vulnerable for scanner testing."""

import os
import subprocess
import pickle
import urllib.request
import xml.etree.ElementTree as ET


def search(request):
    """CWE-79: Cross-Site Scripting - user input reflected without escaping."""
    user_input = request.args.get("q", "")
    return f"<html><body><h1>Results for: {user_input}</h1></body></html>"


def run_diagnostic(request):
    """CWE-78: Command Injection - user input passed directly to shell."""
    hostname = request.args.get("host", "localhost")
    result = os.system("ping -c 1 " + hostname)
    return str(result)


def run_command(request):
    """CWE-78: Another command injection variant using subprocess."""
    cmd = request.form.get("cmd")
    output = subprocess.check_output(cmd, shell=True)
    return output.decode()


def read_file(request):
    """CWE-22: Path Traversal - no sanitization of user-supplied path."""
    filename = request.args.get("file")
    filepath = os.path.join("/var/data/", filename)
    with open(filepath, "r") as f:
        return f.read()


def fetch_url(request):
    """CWE-918: SSRF - fetches arbitrary URL from user input."""
    url = request.args.get("url")
    response = urllib.request.urlopen(url)
    return response.read().decode()


def parse_xml(request):
    """CWE-611: XXE - parses XML without disabling external entities."""
    xml_data = request.data
    tree = ET.fromstring(xml_data)
    return ET.tostring(tree, encoding="unicode")


def load_session(session_data):
    """CWE-502: Insecure Deserialization - unpickle untrusted data."""
    return pickle.loads(session_data)


def redirect(request):
    """CWE-601: Open Redirect - redirects to user-supplied URL without validation."""
    target = request.args.get("next", "/")
    return f'<meta http-equiv="refresh" content="0;url={target}">'
