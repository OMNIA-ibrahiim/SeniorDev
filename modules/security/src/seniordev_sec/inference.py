import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import fields
from pathlib import Path

import torch
import numpy as np
import pandas as pd

from . import context, preprocessing
from .config import Recipe
from .data.chunking import chunk_method
from .model.train import make_collate

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_VERSION = 1
HEAD, TAIL = 'class SeniorDevWrapper {\n', '\n}\n'
METHOD_NODES = ('method_declaration', 'constructor_declaration')


class InferenceError(RuntimeError):
    """The model folder, the rules or the input do not match what the model was trained with."""


class SemgrepNotAvailable(InferenceError):
    """Semgrep is not installed (or not the version of the model card). Predictions need its findings: no fallback."""


# --- input: methods from a file, a code string or a list ---
def _body_of(node):
    return node.child_by_field_name('body')


def extract_methods(source):
    """Returns (methods, warnings). Each method is {'name', 'code', 'start_line', 'end_line'}.
    A class declared inside a method body stays part of that method."""
    warnings, shift, text = [], 0, source
    methods = _extract(text)
    if not methods[0] and not methods[1]:
        text, shift = HEAD + source + TAIL, HEAD.count('\n')
        methods = _extract(text)
        if methods[0]:
            warnings.append('the text has no class around the method(s): it was wrapped in a class to parse it')
    found, has_error = methods
    if has_error and found:
        warnings.append('the file has syntax errors; the methods that parsed were used')
    elif has_error:
        warnings.append('the text could not be parsed as Java and no method was found')
    for m in found:
        m['start_line'] -= shift
        m['end_line'] -= shift
    return found, warnings


def _extract(text):
    src = text.encode('utf-8', errors='surrogatepass')
    tree = preprocessing._parser().parse(src)
    out, stack = [], [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type in METHOD_NODES:
            if _body_of(node) is not None:
                name = node.child_by_field_name('name')
                out.append({'name': name.text.decode('utf-8', 'replace') if name is not None else None,
                            'code': src[node.start_byte:node.end_byte].decode('utf-8', 'replace'),
                            'start_line': node.start_point[0] + 1, 'end_line': node.end_point[0] + 1})
            continue
        stack.extend(reversed(node.children))
    out.sort(key=lambda m: m['start_line'])
    return out, tree.root_node.has_error


def _method_name(code):
    found, _ = extract_methods(code)
    return found[0]['name'] if len(found) == 1 else None


# --- Semgrep, run the same way as the stage-1 scan ---
def _semgrep_modules():
    pkg = ROOT / 'third_party' / 'semgrep_integration' / 'src'
    if str(pkg) not in sys.path:
        sys.path.insert(0, str(pkg))
    from semgrep_integration import runner
    from semgrep_integration.config import resolve_configs
    from semgrep_integration.normalize import normalize
    return runner, resolve_configs, normalize


def check_semgrep(card):
    """Semgrep must be the exact version used for the training findings."""
    runner, _, _ = _semgrep_modules()
    try:
        cmd = runner._semgrep_command()
        out = subprocess.run(cmd + ['--version'], capture_output=True, text=True, timeout=120,
                             env=dict(os.environ, PYTHONUTF8='1')).stdout.strip().splitlines()
    except (runner.SemgrepError, OSError, subprocess.SubprocessError) as err:
        raise SemgrepNotAvailable(
            f'Semgrep is required (the model reads its findings) but could not be run: {err}. '
            f'Install it with: python -m pip install semgrep=={card["semgrep"]["version"]}') from err
    version = out[-1].strip() if out else ''
    if version != card['semgrep']['version']:
        raise SemgrepNotAvailable(f'Semgrep {version or "(unknown version)"} is installed, '
                                  f'but the model was trained with the findings of {card["semgrep"]["version"]}. '
                                  f'Install it with: python -m pip install semgrep=={card["semgrep"]["version"]}')
    return cmd


def check_rules(card, root=ROOT):
    """The rule files must match the sha256 in the model card, otherwise the findings differ from training."""
    paths = []
    for key in ('custom', 'community'):
        spec = card['semgrep'][key]
        rule_path = Path(root) / spec['path']
        if not rule_path.exists():
            raise InferenceError(f'the frozen Semgrep rules are missing: {rule_path}')
        _, got = context.rules_sha256(rule_path)
        if got != spec['sha256']:
            raise InferenceError(f'the Semgrep rules at {rule_path} are not the frozen ones '
                                 f'(sha256 {got[:12]}, the model card says {spec["sha256"][:12]}): '
                                 f'the findings would not be those of training')
        paths.append(str(rule_path.resolve()))
    return paths


def run_scan(codes, card, rules, timeout_s=900):
    """Scans each method alone inside a wrapper class, like the training scan did.
    Returns one {'status', 'errors', 'findings'} per method; finding lines are counted inside the method."""
    runner, resolve_configs, normalize = _semgrep_modules()
    if not codes:
        return []
    configs, custom, rulesets = resolve_configs(ROOT / 'third_party' / 'semgrep_integration')
    configs[0], custom = rules[0], [Path(rules[0]).name]
    configs[1] = rules[1]
    offset = HEAD.count('\n')
    with tempfile.TemporaryDirectory(prefix='seniordev_sg_') as tmp:
        src = Path(tmp) / 'methods'
        src.mkdir()
        names = {}
        for index, code in enumerate(codes):
            file_name = f'm{index:05d}.java'
            names[file_name] = index
            (src / file_name).write_text(HEAD + code.replace('\r\n', '\n').replace('\r', '\n') + TAIL,
                                         encoding='utf-8', newline='\n')
        try:
            raw, info = runner.run_semgrep(src, configs, logs_dir=Path(tmp) / 'logs', timeout_s=timeout_s)
        except runner.SemgrepError as err:
            raise SemgrepNotAvailable(f'Semgrep failed: {err}') from err
        res = normalize(raw, src, 'inference', rulesets, custom, info['logs_path'], info['duration_s'])
    scanned = {os.path.basename(path) for path in raw.get('paths', {}).get('scanned', [])}
    errors = {}
    for err in raw.get('errors', []):
        errors.setdefault(os.path.basename(str(err.get('path', ''))), []).append(
            (err['type'][0] if isinstance(err.get('type'), list) else str(err.get('type'))))
    out = [{'status': 'ok', 'errors': [], 'findings': []} for _ in codes]
    for file_name, index in names.items():
        if file_name not in scanned:
            out[index]['status'] = 'not_scanned'
        elif file_name in errors:
            out[index].update(status='scanned_with_errors', errors=sorted(set(errors[file_name])))
    for finding in res['findings']:
        index = names[finding['location']['file']]
        out[index]['findings'].append({'rule_id': finding['rule_id'],
                                       'rule_source': finding['rule_source'],
                                       'cwe': finding['cwe']['id'],
                                       'severity': finding['severity'],
                                       'message': finding['message'],
                                       'line': finding['location']['start_line'] - offset})
    return out


# --- the model: load it, prepare each method like training, score ---
def cwe_catalog():
    """Built by scripts/build_cwe_info.py (examples come from the train split only)."""
    return json.loads((Path(__file__).with_name('cwe_info.json')).read_text(encoding='utf-8'))


def recipe_from_card(card):
    names = {field.name for field in fields(Recipe)}
    values = {key: (tuple(value) if isinstance(value, list) else value)
              for key, value in card['recipe'].items() if key in names}
    recipe = Recipe(**values)
    if recipe.window != card['recipe']['window'] or recipe.stride != card['recipe']['stride'] or \
            (recipe.window, recipe.overlap, recipe.max_len, recipe.ctx_budget) != \
            (card['input']['code_window'], card['input']['overlap'], card['input']['max_len'], card['input']['context_tokens']):
        raise InferenceError('model_card.json is not consistent (window / stride / max_len / context)')
    return recipe


class Predictor:
    def __init__(self, model_dir, device=None, batch_size=16, semgrep_timeout_s=900):
        from transformers import AutoModelForSequenceClassification, AutoTokenizer
        self.dir = Path(model_dir)
        try:
            self.card = json.loads((self.dir / 'model_card.json').read_text(encoding='utf-8'))
        except FileNotFoundError as e:
            raise InferenceError(f'{self.dir}/model_card.json not found: '
                                 f'give the final_model folder (model/ + model_card.json)') from e
        if not (self.dir / 'model').is_dir():
            raise InferenceError(f'{self.dir}/model/ not found')
        card = self.card
        self.recipe = recipe_from_card(card)
        self.labels = [card['labels'][str(i)] for i in range(len(card['labels']))]
        if card['context'] != json.loads(json.dumps(context.context_format(self.recipe))):
            raise InferenceError('the context format of this code is not the one in model_card.json: '
                                 'the code and the model do not match')
        # Semgrep first: nothing else is worth loading without it
        self.semgrep_cmd = check_semgrep(card)
        self.rules = check_rules(card)
        self.timeout = semgrep_timeout_s
        self.tok = AutoTokenizer.from_pretrained(self.dir / 'model')
        self.model = AutoModelForSequenceClassification.from_pretrained(self.dir / 'model').eval()
        if [self.model.config.id2label[i] for i in range(len(self.labels))] != self.labels:
            raise InferenceError('the model labels differ from model_card.json')
        self.device = device or ('cuda' if torch.cuda.is_available() else 'cpu')
        self.model.to(self.device)
        self.batch_size = batch_size
        self.catalog = cwe_catalog()
        self.version = {'code_hash': card['code_hash'], 'data_sha256': card['data_sha256'], 'seed': card['seed'],
                        'arm': card['arm'], 'trained_on': card['trained_on']}

    def prepare(self, raw, findings):
        """Same steps as training: normalise, move the findings to the new lines, build the context, chunk."""
        code, _, orig, _, _ = preprocessing.normalise_code(raw)
        sid = 'method'
        pairs = sorted({(int(f['line']), f['cwe']) for f in findings})
        row = pd.DataFrame({'sample_id': [sid], 'code_raw': [raw], 'source_code': [code], 'orig_lines': [orig]})
        moved, _ = context.move_findings({sid: [list(p) for p in pairs]} if pairs else {}, row)
        if sid in moved:
            ctx = context.semgrep_ids(self.tok, code, moved[sid], self.recipe.ctx_budget)
        else:
            ctx = self.tok(card_no_finding(self.card), add_special_tokens=False)['input_ids']
        chunks = [ids for ids, _ in chunk_method(self.tok, code, [], self.recipe.window, self.recipe.stride)]
        return {'code': code, 'orig_lines': orig, 'ctx': ctx, 'used': set(orig), 'chunks': chunks}

    @torch.no_grad()
    def score(self, prepared):
        """A method gets the probabilities of its chunk with the lowest P(SECURE), as in training."""
        items = [(k, ids, 0, 1.0) for k, p in enumerate(prepared) for ids in p['chunks']]
        collate = make_collate(self.tok, {k: p['ctx'] for k, p in enumerate(prepared)}, self.recipe.max_len)
        best = {}
        for start in range(0, len(items), self.batch_size):
            ids, mask, _, keys, _ = collate(items[start:start + self.batch_size])
            with torch.autocast('cuda', dtype=torch.float16, enabled=self.device == 'cuda'):
                p = (self.model(input_ids=ids.to(self.device), attention_mask=mask.to(self.device))
                     .logits.float().softmax(-1).cpu().numpy())
            for k, probs in zip(keys, p):
                if k not in best or probs[0] < best[k][0]:
                    best[k] = probs
        return [best[k] for k in range(len(prepared))], [len(p['chunks']) for p in prepared]

    def predict_file(self, path):
        text = Path(path).read_bytes().decode('utf-8', errors='replace')
        methods, warnings = extract_methods(text)
        for method in methods:
            method['file'] = str(path)
        return self._run(methods, warnings)

    def predict_code(self, code, file=None):
        methods, warnings = extract_methods(code)
        for method in methods:
            method['file'] = file
        return self._run(methods, warnings)

    def predict_methods(self, methods):
        """Each item is the code string, or a dict with 'code' (and optional file, name, start_line, end_line)."""
        items = []
        for method in methods:
            item = {'code': method} if isinstance(method, str) else dict(method)
            if not isinstance(item.get('code'), str) or not item['code'].strip():
                raise InferenceError(f'a method without code: {str(method)[:80]}')
            item.setdefault('file', None)
            item.setdefault('start_line', None)
            item.setdefault('end_line', None)
            item['name'] = item.get('name') or _method_name(item['code'])
            items.append(item)
        return self._run(items, [])

    def _run(self, methods, warnings):
        warnings = list(warnings)
        scans = run_scan([method['code'] for method in methods], self.card, self.rules, self.timeout)
        prepared = [self.prepare(method['code'], scan['findings']) for method, scan in zip(methods, scans)]
        probs, n_chunks = self.score(prepared) if methods else ([], [])
        results = []
        for method, scan, prep, probs_one, chunk_count in zip(methods, scans, prepared, probs, n_chunks):
            if scan['status'] != 'ok':
                warnings.append(f'{method.get("file") or "method"}:{method["name"]}: '
                                f'Semgrep status {scan["status"]} {scan["errors"]}')
            results.append(self._result(method, scan, prep, probs_one, chunk_count))
        return {'schema_version': SCHEMA_VERSION, 'results': results, 'warnings': warnings}

    def _result(self, m, scan, prepared, pr, n_chunks):
        class_index = int(np.argmax(pr))
        cls = self.labels[class_index]
        first = m['start_line']
        findings = []
        for f in scan['findings']:
            findings.append({'rule_id': f['rule_id'], 'rule_source': f['rule_source'],
                             'cwe': f['cwe'], 'severity': f['severity'],
                             'message': f['message'], 'line_in_method': f['line'],
                             'line': None if first is None else first + f['line'] - 1,
                             'used_in_context': f['line'] in prepared['used']})
        findings.sort(key=lambda f: (f['line_in_method'], f['rule_id']))
        return {'file': m['file'], 'method_name': m['name'], 'start_line': m['start_line'], 'end_line': m['end_line'],
                'predicted_class': cls, 'is_vulnerable': class_index != 0, 'score': float(pr[class_index]),
                'probabilities': {label: float(prob) for label, prob in zip(self.labels, pr)},
                'vulnerability_score': float(1 - pr[0]),
                'semgrep': {'status': scan['status'], 'errors': scan['errors'], 'findings': findings},
                'cwe_info': self.catalog['cwes'].get(cls),
                'chunks': n_chunks, 'model_version': dict(self.version)}


# --- helper ---
def card_no_finding(card):
    return card['context']['no_finding']
