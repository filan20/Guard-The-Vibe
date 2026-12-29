# Clean Python deserialization and config sample (must produce 0 findings).
import torch
import yaml


def load_safe(raw_yaml: str, model_path: str):
    cfg = yaml.load(raw_yaml, Loader=yaml.SafeLoader)
    weights = torch.load(model_path, weights_only=True)
    return cfg, weights
