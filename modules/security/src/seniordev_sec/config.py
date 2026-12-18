"""Fixed settings in one place. Changing the recipe makes new runs not comparable with the old ones.
New runs are compared with a control trained on v2, not with stage 1."""
from dataclasses import asdict, dataclass

LABELS = ['SECURE', 'CWE-89', 'CWE-79', 'CWE-78', 'CWE-22']
L2I = {l: i for i, l in enumerate(LABELS)}

# counts and chunk fingerprints are checked before training: a new transformers version
# could cut the code differently without any error.
DATASETS = {
    # every new training uses v2 (docs/PREPROCESSING.md)
    'v2': {'file': 'final_dataset_v2.jsonl',
           'sha256': 'f36ae5a5ac75dac53cb2f39f19fc31df4681f88d23ddf92637cfdd868efb5405',
           'counts': {'train': [10202, 1284], 'val': [1026, 161], 'test': [1282, 180]},
           'chunks': {'train': [12476, 'f9c41e009ea25965'], 'val': [1345, '3a97d3a0d58d5fe6'], 'test': [1680, '8a4f2bd8c693cc10']},
           # random split of the same file (column split_random), only for the random_v2 notebook
           'random': {'col': 'split_random',
                      'classes': {'train': [8710, 328, 557, 43, 370], 'val': [1093, 40, 72, 4, 48], 'test': [1082, 42, 68, 6, 47]},
                      'pairs_train_test': 114,
                      'chunks': {'train': [12276, '480ed415aa15e08f'], 'val': [1646, 'fd4f02b162b32148'], 'test': [1623, '4959e64c40c55478']}},
           # stage-1 Semgrep findings after moving them to the v2 lines
           'semgrep': {'moved': 1029, 'lost': 0, 'methods_not_in_data': 1, 'flagged_methods': 658},
           # baseline v2 = control of the tuning, phase D (docs/TUNING_V2.md)
           'baseline': {'config': 'lr1e-05_ep6', 'torch': '2.11.0+cu130', 'transformers': '5.20.2', 'gpu': 'T4'}},
    # stage-1 data, only to reproduce stage 1
    'clean': {'file': 'final_dataset_clean.jsonl',
              'counts': {'train': [10226, 1298], 'val': [1026, 161], 'test': [1282, 180]},
              'chunks': {'train': [13631, 'e828e29bdfc41b06'], 'val': [1522, 'bfcfce0f9da3704c'], 'test': [1812, 'f191a3fc00c8e516']}},
}
# frozen local rules (never the registry): inference must scan with exactly these files
SEMGREP = {'version': '1.187.0',
           'custom': {'path': 'stage1_semgrep/rules/seniordev_java_wide.yaml',
                      'sha256': 'ba8478d1e43753c8825249af46694df26989a76b5970682ae19c820a4987010c'},
           'community': {'path': 'third_party/semgrep_integration/semgrep-community-rules/java', 'files': 253,
                         'sha256': '71b4a6b261c2b0313e7556a2c5093836e5ef984769ee60b368cf128726ee4bd9'},
           'wrapper': 'every method alone in a file: "class SeniorDevWrapper {\\n" + code + "\\n}\\n", no imports',
           'runner': 'third_party/semgrep_integration (runner.run_semgrep + normalize.normalize: rule -> CWE, duplicates merged)',
           'scan': 'stage1_semgrep/code/1_run_semgrep.py'}

DATA_VERSION = 'v2'
DATA_FILE = DATASETS[DATA_VERSION]['file']
EXPECTED_COUNTS = DATASETS[DATA_VERSION]['counts']
EXPECTED_CHUNKS = DATASETS[DATA_VERSION]['chunks']


@dataclass(frozen=True)
class Recipe:
    model_name: str = 'microsoft/graphcodebert-base'
    # 64 context tokens + 444 code tokens + 4 special = 512. The code window is fixed,
    # so the chunks never depend on the context.
    max_len: int = 512
    ctx_budget: int = 64
    overlap: int = 126
    max_secure_chunks: int = 8
    # v2 length weights (train only)
    length_bins: int = 10
    max_weight: float = 4.0
    # 'weights' = class weights in the loss (default). The oversample cap is not tuned.
    balance: str = 'weights'
    oversample_cap: int = 4
    # off by default (tried in the tuning, docs/TUNING_V2.md)
    source_balance: bool = False
    # the model is the average of the last avg_last epochs, never an epoch picked on val
    batch_size: int = 16
    epochs: int = 6
    lr: float = 1e-5
    weight_decay: float = 0.01
    warmup: float = 0.1
    avg_last: int = 3
    seeds: tuple = (1, 2, 3)

    @property
    def window(self):
        return self.max_len - 4 - self.ctx_budget

    @property
    def stride(self):
        return self.window - self.overlap

    def to_dict(self):
        return {**asdict(self), 'window': self.window, 'stride': self.stride}


# how two arms are compared (decided before training)
MAIN_METRICS = ('pr_auc', 'binary_f1', 'pair_acc')
LOWER_IS_BETTER = ('fpr_secure',)
# 2 x std of the old baseline: 3 seeds can give a tiny std by luck, so the noise is never taken below this
NOISE_FLOOR = {'pr_auc': 0.028, 'binary_f1': 0.040, 'roc_auc': 0.025, 'strat_auc': 0.028, 'fpr_secure': 0.016}
