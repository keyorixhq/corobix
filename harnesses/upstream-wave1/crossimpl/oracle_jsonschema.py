# Persistent JSON Schema reference oracle: one JSON request per line on stdin
# ({"schema": ..., "instance": ...}), one JSON answer per line on stdout.
import json, sys
try:
    import jsonschema
    from jsonschema import Draft202012Validator as V
    from importlib.metadata import version
    print(json.dumps({"ready": version("jsonschema")}), flush=True)
except Exception as e:  # noqa
    print(json.dumps({"error": str(e)}), flush=True)
    sys.exit(1)

sys.setrecursionlimit(2000)
for line in sys.stdin:
    try:
        req = json.loads(line)
        schema, inst = req["schema"], req["instance"]
        try:
            V.check_schema(schema)
        except Exception as e:
            print(json.dumps({"schema_invalid": True, "err": type(e).__name__}), flush=True)
            continue
        v = V(schema)
        print(json.dumps({"valid": bool(v.is_valid(inst))}), flush=True)
    except RecursionError:
        print(json.dumps({"schema_invalid": True, "err": "RecursionError"}), flush=True)
    except Exception as e:
        print(json.dumps({"err": type(e).__name__ + ": " + str(e)[:80]}), flush=True)
