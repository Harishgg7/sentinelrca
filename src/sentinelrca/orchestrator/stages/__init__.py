"""Five connected agent stages."""

from sentinelrca.orchestrator.stages.diagnose import run_diagnose
from sentinelrca.orchestrator.stages.investigate import run_investigate
from sentinelrca.orchestrator.stages.observe_detect import run_observe_detect
from sentinelrca.orchestrator.stages.package import run_package
from sentinelrca.orchestrator.stages.recommend import run_recommend

__all__ = [
    "run_diagnose",
    "run_investigate",
    "run_observe_detect",
    "run_package",
    "run_recommend",
]
