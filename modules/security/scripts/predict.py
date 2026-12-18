"""Classify the methods of a Java file with the final model (output format: docs/OUTPUT_SCHEMA.md)."""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import torch
from seniordev_sec.inference import InferenceError, Predictor


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('input', help='a .java file, or a .json list of methods')
    parser.add_argument('--model', required=True, help='the final_model folder (model/ + model_card.json)')
    parser.add_argument('--out', default=None, help='where to write the JSON (default: print it)')
    parser.add_argument('--device', default=None, help='cpu or cuda (default: cuda if there is one)')
    args = parser.parse_args()
    try:
        predictor = Predictor(args.model, device=args.device)
        path = Path(args.input)
        if not path.is_file():
            raise InferenceError(f'{path} not found')
        if path.suffix.lower() == '.json':
            res = predictor.predict_methods(json.loads(path.read_text(encoding='utf-8')))
        else:
            res = predictor.predict_file(path)
    except InferenceError as e:
        print(f'ERROR: {e}', file=sys.stderr)
        sys.exit(2)
    text = json.dumps(res, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(text, encoding='utf-8')
        n_methods = len(res['results'])
        n_vuln = sum(result['is_vulnerable'] for result in res['results'])
        print(f'{n_methods} methods, {n_vuln} predicted vulnerable -> {args.out}'
              + (f' ({len(res["warnings"])} warnings)' if res['warnings'] else ''))
    else:
        print(text)


if __name__ == '__main__':
    main()
