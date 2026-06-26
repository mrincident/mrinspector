"""Entry point. Run, then: export ANTHROPIC_BASE_URL=http://127.0.0.1:8080"""
import os, yaml, uvicorn
from privacy_proxy.proxy import create_app
from privacy_proxy.config import load_custom_terms

cfg_path = os.environ.get("PRIVACY_CONFIG", "config.yaml")
with open(cfg_path) as f:
    config = yaml.safe_load(f)
# Resolve the custom denylist file (relative to the config) into config.
# Fail closed: if a file is configured but unreadable, refuse to start rather
# than run with no denylist and silently forward terms in clear.
load_custom_terms(config, base_dir=os.path.dirname(os.path.abspath(cfg_path)))
app = create_app(config)

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=int(os.environ.get("PORT", "8080")))
