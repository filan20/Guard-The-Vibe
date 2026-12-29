# Intentionally vulnerable deserialization/XXE sample for GTV-037.
import pickle

import torch
import yaml


def load_untrusted(raw_bytes: bytes, raw_yaml: str, model_path: str):
    obj = pickle.loads(raw_bytes)
    cfg = yaml.load(raw_yaml)
    weights = torch.load(model_path)
    return obj, cfg, weights
