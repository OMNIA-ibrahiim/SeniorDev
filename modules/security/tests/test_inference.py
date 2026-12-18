"""Inference with a tiny RANDOM model (CPU, no training, no GPU, the real Semgrep 1.187.0 with the frozen rules). Run: python tests/test_inference.py

1. methods are extracted from a .java file (constructors yes, abstract no, anonymous classes stay inside their method)
2. file in -> JSON out through scripts/predict.py; fields, probabilities, the Semgrep finding of an injectable query
3. the SAME preprocessing as training: on real v2 test methods, normalise_code, the Semgrep findings, the context ids and the
   chunks equal what the training code builds (context.semgrep_context, chunking.build_chunks)
4. Semgrep missing / another version / changed rule files -> a clear error, no result
5. a list of methods (strings and dicts), a bare method as a code string, a method Semgrep cannot parse (status reported)
"""
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import torch  # first: on Windows torch fails to load after pandas (WinError 1114)
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from seniordev_sec import config, context, inference  # noqa: E402
from seniordev_sec.data import chunking, load  # noqa: E402
from seniordev_sec.inference import InferenceError, Predictor, SemgrepNotAvailable, extract_methods  # noqa: E402

JAVA = '''package demo;

import java.sql.*;

public class Dao {
    private final Connection conn;

    public Dao(Connection c) {
        this.conn = c;
    }

    /** Looks a user up. */
    @Deprecated
    public ResultSet find(String name) throws SQLException {
        // build the query
        Statement st = conn.createStatement();
        return st.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
    }

    public int count() {
        return 3;
    }

    abstract static class Shape {
        abstract double area();
    }

    public Runnable make(final String s) {
        return new Runnable() {
            public void run() {
                System.out.println(s);
            }
        };
    }
}
'''


def make_model(folder):
    """A tiny random RoBERTa + the GraphCodeBERT tokenizer + a model_card.json with the keys of the final_model notebook."""
    from transformers import AutoTokenizer, RobertaConfig, RobertaForSequenceClassification
    folder = Path(folder)
    torch.manual_seed(0)
    R = config.Recipe()
    tok = AutoTokenizer.from_pretrained(R.model_name)
    m = RobertaForSequenceClassification(RobertaConfig(vocab_size=len(tok), hidden_size=16, num_hidden_layers=1, num_attention_heads=2,
                                                       intermediate_size=32, max_position_embeddings=514, num_labels=5))
    m.config.id2label, m.config.label2id = dict(enumerate(config.LABELS)), {l: i for i, l in enumerate(config.LABELS)}
    m.save_pretrained(folder / 'model')
    tok.save_pretrained(folder / 'model')
    card = {'arm': 'semgrep', 'seed': 1, 'recipe': R.to_dict(), 'code_hash': 'testcodehash', 'code_version': 'test',
            'data_file': 'final_dataset_v2.jsonl', 'data_sha256': config.DATASETS['v2']['sha256'],
            'labels': {str(i): l for i, l in enumerate(config.LABELS)},
            'input': {'max_len': R.max_len, 'context_tokens': R.ctx_budget, 'code_window': R.window, 'overlap': R.overlap, 'stride': R.stride},
            'context': json.loads(json.dumps(context.context_format(R))), 'semgrep': config.SEMGREP, 'trained_on': 'test'}
    (folder / 'model_card.json').write_text(json.dumps(card, indent=1), encoding='utf-8')
    return card


def refused(fn, exc, text):
    try:
        fn()
    except exc as e:
        assert text in str(e), f'{text!r} not in {e}'
        return str(e)
    raise AssertionError(f'no {exc.__name__} raised')


def main():
    t0 = time.time()
    tmp = Path(tempfile.mkdtemp(prefix='seniordev_inf_'))
    card = make_model(tmp / 'final_model')

    # ---------- 1. extraction ----------
    found, warn = extract_methods(JAVA)
    names = [m['name'] for m in found]
    assert names == ['Dao', 'find', 'count', 'make'], names               # abstract area() skipped, run() stays inside make()
    assert [(m['start_line'], m['end_line']) for m in found] == [(8, 10), (13, 18), (20, 22), (28, 34)], \
        [(m['start_line'], m['end_line']) for m in found]
    assert found[1]['code'].startswith('@Deprecated') and 'executeQuery' in found[1]['code'] and not warn
    bare, w = extract_methods('public int f(int x) { return x + 1; }')
    assert [m['name'] for m in bare] == ['f'] and bare[0]['start_line'] == 1 and not w, (bare, w)
    print('ok 1: methods extracted (constructor yes, abstract no, anonymous class inside its method), lines are file lines')

    # ---------- 2. file in -> JSON out (the CLI) ----------
    (tmp / 'Dao.java').write_text(JAVA, encoding='utf-8')
    r = subprocess.run([sys.executable, str(ROOT / 'scripts' / 'predict.py'), str(tmp / 'Dao.java'), '--model', str(tmp / 'final_model'),
                        '--out', str(tmp / 'result.json'), '--device', 'cpu'], capture_output=True, text=True, encoding='utf-8')
    assert r.returncode == 0, r.stderr[-2000:]
    out = json.loads((tmp / 'result.json').read_text(encoding='utf-8'))
    assert out['schema_version'] == 1 and [x['method_name'] for x in out['results']] == names
    for x in out['results']:
        assert x['file'] == str(tmp / 'Dao.java') and x['start_line'] <= x['end_line']
        p = x['probabilities']
        assert list(p) == config.LABELS and abs(sum(p.values()) - 1) < 1e-5
        assert x['predicted_class'] == max(p, key=p.get) and x['score'] == p[x['predicted_class']]
        assert x['is_vulnerable'] == (x['predicted_class'] != 'SECURE') and abs(x['vulnerability_score'] - (1 - p['SECURE'])) < 1e-9
        assert (x['cwe_info'] is None) == (not x['is_vulnerable'])
        if x['cwe_info']:
            assert x['cwe_info']['id'] == x['predicted_class'] and x['cwe_info']['mitre_url'].startswith('https://cwe.mitre.org/')
        assert x['model_version'] == {'code_hash': 'testcodehash', 'data_sha256': card['data_sha256'], 'seed': 1, 'arm': 'semgrep',
                                      'trained_on': 'test'}
        assert x['semgrep']['status'] == 'ok' and 'confidence' not in x
    f = out['results'][1]['semgrep']['findings']
    assert f and all(k in f[0] for k in ('rule_id', 'cwe', 'line', 'line_in_method', 'used_in_context')), f
    assert any(x['cwe'] == 'CWE-89' for x in f) and all(x['line'] == 13 + x['line_in_method'] - 1 for x in f), f
    assert all(x['used_in_context'] for x in f if x['line_in_method'] not in (2, 3))   # not a comment / annotation line
    assert not out['results'][2]['semgrep']['findings']
    print(f'ok 2: scripts/predict.py file -> JSON: {len(out["results"])} methods; the injectable query was flagged by '
          f'{sorted({x["rule_id"].split(".")[-1] for x in f})} (CWE-89, file line {f[0]["line"]})')

    # ---------- 3. same preprocessing as training ----------
    P = Predictor(tmp / 'final_model', device='cpu')
    DS = config.DATASETS['v2']
    df = load.load_clean(str(ROOT / DS['file']), DS['counts'])
    te = df[df.split == 'test'].copy()
    ids = set(te.sample_id)
    sg = context.findings_from_scan(ROOT / 'stage1_semgrep' / 'results' / 'findings.jsonl', ids)
    moved, st = context.move_findings(sg, te)
    flagged = sorted(s for s in moved)
    rng = np.random.default_rng(0)
    pick = list(rng.choice(flagged, 12, replace=False)) + list(rng.choice(sorted(ids - set(flagged)), 12, replace=False))
    # a flagged method that lost a finding on a comment line, if there is one
    sub = te[te.sample_id.isin(pick)].copy()
    sub['w'] = 1.0
    scans = inference.run_scan(list(sub.code_raw), P.card, P.rules)
    ctx_train = context.semgrep_context(P.tok, sub, moved, P.recipe)
    rows = chunking.build_chunks(P.tok, sub, False, P.recipe)
    by_sid = {}
    for sid, cid, _, _ in rows:
        by_sid.setdefault(sid, []).append(cid)
    n_find = 0
    for r_, scan in zip(sub.itertuples(), scans):
        mine = sorted({(f['line'], f['cwe']) for f in scan['findings']})
        assert mine == sorted(map(tuple, sg.get(r_.sample_id, []))), (r_.sample_id, mine, sg.get(r_.sample_id))
        n_find += len(mine)
        prep = P.prepare(r_.code_raw, scan['findings'])
        assert prep['code'] == r_.source_code and prep['orig_lines'] == list(r_.orig_lines), r_.sample_id
        assert prep['ctx'] == ctx_train[r_.sample_id], (r_.sample_id, P.tok.decode(prep['ctx']), P.tok.decode(ctx_train[r_.sample_id]))
        assert prep['chunks'] == by_sid[r_.sample_id], r_.sample_id
    assert n_find > 0 and any(len(v) > 1 for v in by_sid.values()), 'the sample must hold findings and a multi-chunk method'
    print(f'ok 3: {len(sub)} real v2 test methods ({len(flagged)} of the test are flagged, {n_find} findings in this sample): the Semgrep '
          f'findings, code, orig_lines, context ids and chunks equal the training ones (multi-chunk methods: '
          f'{sum(len(v) > 1 for v in by_sid.values())})')

    # ---------- 4. Semgrep missing / wrong version / changed rules ----------
    runner, _, _ = inference._semgrep_modules()
    real = runner._semgrep_command
    runner._semgrep_command = lambda: (_ for _ in ()).throw(runner.SemgrepError('semgrep was not found'))
    try:
        msg = refused(lambda: Predictor(tmp / 'final_model', device='cpu'), SemgrepNotAvailable, 'Semgrep is required')
    finally:
        runner._semgrep_command = real
    assert 'pip install semgrep==1.187.0' in msg
    bad = json.loads(json.dumps(card))
    bad['semgrep']['version'] = '9.9.9'
    (tmp / 'v').mkdir()
    shutil.copytree(tmp / 'final_model' / 'model', tmp / 'v' / 'model')
    (tmp / 'v' / 'model_card.json').write_text(json.dumps(bad), encoding='utf-8')
    refused(lambda: Predictor(tmp / 'v', device='cpu'), SemgrepNotAvailable, 'trained with the findings of 9.9.9')
    bad = json.loads(json.dumps(card))
    bad['semgrep']['custom']['sha256'] = '0' * 64
    (tmp / 'v' / 'model_card.json').write_text(json.dumps(bad), encoding='utf-8')
    refused(lambda: Predictor(tmp / 'v', device='cpu'), InferenceError, 'are not the frozen ones')
    refused(lambda: Predictor(tmp / 'nothing', device='cpu'), InferenceError, 'model_card.json not found')
    r = subprocess.run([sys.executable, str(ROOT / 'scripts' / 'predict.py'), str(tmp / 'Dao.java'), '--model', str(tmp / 'v'),
                        '--out', str(tmp / 'never.json')], capture_output=True, text=True, encoding='utf-8')
    assert r.returncode == 2 and 'not the frozen ones' in r.stderr and not (tmp / 'never.json').exists(), (r.returncode, r.stderr)
    print('ok 4: no Semgrep / another Semgrep version / changed rule files / missing model folder -> a clear error (CLI exit 2, no file written)')

    # ---------- 5. other inputs ----------
    res = P.predict_methods(['public int add(int a, int b) { return a + b; }',
                             {'code': found[1]['code'], 'file': 'Dao.java', 'start_line': 13, 'end_line': 18},
                             'this is not java {{{'])
    a, b, c = res['results']
    assert a['method_name'] == 'add' and a['file'] is None and a['start_line'] is None and a['semgrep']['findings'] == []
    assert b['file'] == 'Dao.java' and b['method_name'] == 'find' and b['semgrep']['findings'][0]['line'] == 13 + b['semgrep']['findings'][0]['line_in_method'] - 1
    assert c['semgrep']['status'] in ('scanned_with_errors', 'not_scanned') and res['warnings'], c['semgrep']
    one = P.predict_code('public void run(String c) throws Exception { Runtime.getRuntime().exec(c); }')
    assert [x['method_name'] for x in one['results']] == ['run'] and not one['warnings'] and one['results'][0]['start_line'] == 1
    assert P.predict_methods([])['results'] == []
    refused(lambda: P.predict_methods(['   ']), InferenceError, 'a method without code')
    print(f'ok 5: a list of methods (str and dict), a bare method as a code string, an unparsable method (Semgrep status '
          f'{c["semgrep"]["status"]!r}, reported in warnings), an empty list')
    print(f'all inference tests passed in {time.time() - t0:.0f} s')


if __name__ == '__main__':
    main()
