from pathlib import Path
from typing import List

from setuptools import find_packages, setup

HYPEN_E_DOT = "-e ."


def get_requirements(file_path: str) -> List[str]:
    """Return the list of requirements, skipping blanks, comments and '-e .'."""
    with open(file_path, encoding="utf-8") as file_obj:
        requirements = [line.strip() for line in file_obj.readlines()]
    return [r for r in requirements if r and not r.startswith(("#", "-")) and r != HYPEN_E_DOT]


setup(
    name="network_anomaly_analytics",
    version="0.1.0",
    description="Reproducible data workflow for network anomaly and intrusion analytics (prototype)",
    long_description=Path("README.md").read_text(encoding="utf-8"),
    long_description_content_type="text/markdown",
    author="Avipsha Banerjee",
    author_email="avipshabanerjee1@gmail.com",
    url="https://github.com/avyban1/Network-Anomaly-and-Intrusion-Analytics",
    python_requires=">=3.10",
    packages=find_packages(exclude=("tests", "tests.*")),
    install_requires=get_requirements("requirements.txt"),
    license="MIT",
)
