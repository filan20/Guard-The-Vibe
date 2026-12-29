---
name: deserialization-xml-guard
description: Eliminate Remote Code Execution and DoS from unsafe deserialization (Python pickle, PyYAML yaml.load, PyTorch torch.load, PHP unserialize) and XML External Entity (XXE) parsers.
---

# Deserialization & XML (XXE) Guard

When AI assistants serialize cached objects, ML models, config files, or XML feeds, they frequently default to unsafe deserializers (`pickle.loads`, `yaml.load`, `torch.load`, PHP `unserialize`) that execute arbitrary code on untrusted input.

## When to Activate
- Python, PHP, Java, or Node.js codebases parsing YAML, XML/SVG/RSS/SOAP feeds, ML checkpoints (`.pt`/`.pkl`), Redis cached objects, or serialized cookies/sessions.

## Mandatory Checks

### 1. Ban Unsafe Binary/Object Deserialization
Never deserialize untrusted bytes (uploads, Redis values reachable by users, cookies, webhook payloads) using code-executing formats:
- **Vulnerable (Python):** `pickle.loads(data)` or `torch.load(model_path)`
- **Secure (Python):** Use `json.loads()` / `msgpack` for data, and `torch.load(model_path, weights_only=True)` or `safetensors` for model weights.
- **Vulnerable (PHP):** `unserialize($_POST["payload"])`
- **Secure (PHP):** Use `json_decode(...)` (or `unserialize($s, ['allowed_classes' => false])` only for legacy trusted internal payloads).

### 2. Safe YAML Loading
Always use PyYAML's safe loader:
- **Vulnerable:** `yaml.load(raw_yaml)` or `yaml.unsafe_load(raw_yaml)`
- **Secure:** `yaml.safe_load(raw_yaml)` or `yaml.load(raw_yaml, Loader=yaml.SafeLoader)`

### 3. Prevent XXE & Billion-Laughs XML DoS
- Disable external DTD/entity resolution in XML parsers (`resolve_entities=False`, `no_network=True` in `lxml`; use `defusedxml` in Python; disable `LIBXML_NOENT` in PHP).
- Enforce maximum XML document size and nesting depth before parsing.

## Mapped Scanner Rules
- `GTV-037` (`CRITICAL`): Unsafe deserialization (`pickle.load(s)`, `yaml.load` without `SafeLoader`, `torch.load` without `weights_only=True`, PHP `unserialize($_...)`) or XML `resolve_entities=True`

## Verification Checklist
- [ ] Zero untrusted inputs reach `pickle`, `marshal`, `yaml.load` (unsafe), `torch.load` (without `weights_only=True`), or PHP `unserialize`
- [ ] All XML parsers disable external entities/DTDs (e.g. `defusedxml`)
- [ ] Serialized sessions/caches use JSON with HMAC signing or strict schema validation
