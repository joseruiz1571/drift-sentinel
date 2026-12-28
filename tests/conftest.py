import json
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def bundle(tmp_path):
    return shutil.copytree(ROOT / "fixtures/clean", tmp_path / "bundle")


@pytest.fixture
def edit(bundle):
    def change(name, mutate):
        path = bundle / name
        data = json.loads(path.read_bytes())
        mutate(data)
        path.write_text(json.dumps(data, indent=4))

    return change
