"""Verify design schemas using in-memory controls, without writing evidence.

These are schema/tooling checks. They do not execute runtime enforcement,
validate attestation signatures, or establish that a CVE is mitigated.
"""

import copy
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.checklib import cli, require, scenario_validator, strict_json, strict_yaml


def verify(root):
    spec_dir = root / "docs/spec"
    schema, validator = scenario_validator(spec_dir)
    example = strict_yaml((spec_dir / "contracts/scenario.example.yaml").read_text(encoding="utf-8"))
    errors = list(validator.iter_errors(example))
    require(not errors, "invalid disabled example: " + "; ".join(error.message for error in errors[:3]))
    require(example["spec"]["enabled"] is False and example["spec"]["designOnly"] is True
            and example["spec"]["mode"] == "DISABLED"
            and example["spec"]["localValidation"] == "UNTESTED"
            and example["spec"]["evidenceMaturity"] == "DESIGN_ONLY", "fixture must remain disabled and untested")
    results = [("draft-2020-12-metaschema", "PASS"), ("disabled-example-with-format-checker", "PASS")]

    def invalid(name, base, mutate):
        item = copy.deepcopy(base)
        mutate(item)
        require(bool(list(validator.iter_errors(item))), name + " unexpectedly passed")
        results.append((name, "PASS"))

    # This control exists only in memory. It is not a deployment example or test evidence.
    control=copy.deepcopy(example);c=control['spec']
    c.update(designOnly=False,enabled=True,mode='ENFORCE',evidenceMaturity='DOCUMENTED_MECHANISM',localValidation='PASSED')
    c['applicability']['status']='AFFECTED';c['applicability']['advisoryIds']=['VETOMESH-STRUCTURAL-TEST-FIXTURE']
    c['logicalIR']['effect']='DENY_OPERATION';c['logicalIR']['boundary']['phase']='BEFORE_PROTECTED_EFFECT'
    c['coverage']['claim']='ALL_APPLICABLE_ROUTES'
    for route in c['coverage']['routes']:route['assessment']['status']='COVERED'
    c['coverage']['existingFileDescriptors']['status']='NOT_APPLICABLE'
    c['artifacts']=[{'id':'synthetic-native','role':'NATIVE_POLICY','mediaType':'application/json','digest':'sha256:'+'a'*64,'sizeBytes':1},
                    {'id':'synthetic-test-report','role':'TEST_REPORT','mediaType':'application/json','digest':'sha256:'+'b'*64,'sizeBytes':1}]
    v=c['variants'][0];v['nativePayloadArtifactId']='synthetic-native';v['requiredCapabilities']=['synthetic-capability']
    h=v['hooks'][0];h.update(kind='LSM',attachType='BPF_LSM_MAC',hookReturnType='INT_ERRNO',canDeny=True,phase='BEFORE_PROTECTED_EFFECT')
    h['returnSemantics'].update(convention='MAC_ERRNO',successValue='0',denialValue='NEGATIVE_ERRNO')
    for row in c['compatibility']:
        row.update(localValidation='PASSED',testedAt='2026-12-03T20:35:11Z',testSuiteDigest='sha256:'+'c'*64,testReportArtifactIds=['synthetic-test-report'])
        for key,fact in row['tuple'].items():
            if key=='activeLsmChain' or key=='persistentPolicyCapabilities':val=['synthetic']
            elif key.endswith('Digest'):val='sha256:'+'d'*64
            else:val='synthetic'
            row['tuple'][key]={'state':'KNOWN','value':val}
    for row in c['evidenceMatrix']:row['localValidation']='PASSED'
    require(not list(validator.iter_errors(control)), 'synthetic positive control failed')
    results.append(('synthetic-positive-control-in-memory-only','PASS'))

    for value in ['UNTESTED','FAILED','NOT_APPLICABLE']:
        invalid('enforce-local-'+value,control,lambda d,v=value:d['spec'].__setitem__('localValidation',v))
    for value in ['UNKNOWN','FIXED','NOT_AFFECTED']:
        invalid('enforce-applicability-'+value,control,lambda d,v=value:d['spec']['applicability'].__setitem__('status',v))
    for value in ['DESIGN_ONLY','UNKNOWN']:
        invalid('enforce-maturity-'+value,control,lambda d,v=value:d['spec'].__setitem__('evidenceMaturity',v))
    invalid('deny-missing-boundary',control,lambda d:d['spec']['logicalIR'].pop('boundary'))
    invalid('deny-no-routes',control,lambda d:d['spec']['coverage'].__setitem__('routes',[]))
    invalid('deny-after-protected-effect',control,lambda d:d['spec']['logicalIR']['boundary'].__setitem__('phase','AFTER_PROTECTED_EFFECT'))
    for value in ['UNKNOWN','UNCOVERED']:
        invalid('all-routes-existing-fd-'+value,control,lambda d,v=value:d['spec']['coverage']['existingFileDescriptors'].__setitem__('status',v))
    invalid('deny-void-hook',control,lambda d:d['spec']['variants'][0]['hooks'][0].__setitem__('hookReturnType','VOID'))
    invalid('lsm-backend-defined-return-bypass',control,lambda d:d['spec']['variants'][0]['hooks'][0].update(hookReturnType='BACKEND_DEFINED',returnSemantics={'convention':'BACKEND_NATIVE','successValue':'BACKEND_DEFINED','denialValue':'BACKEND_DEFINED','preservesPriorDeny':True,'usesSetRetval':False,'composition':'Synthetic invalid return convention.'}))
    invalid('mac-wrong-success-value',control,lambda d:d['spec']['variants'][0]['hooks'][0]['returnSemantics'].__setitem__('successValue','1'))
    invalid('cgroup-mac-convention',control,lambda d:d['spec']['variants'][0]['hooks'][0].__setitem__('attachType','BPF_LSM_CGROUP'))
    invalid('unknown-adaptation-scope',example,lambda d:d['spec'].__setitem__('adaptationScope','FUTURE_UNKNOWN_SCOPE'))
    invalid('missing-requires-restart',example,lambda d:d['spec'].pop('requiresRestart'))
    invalid('workload-recreate-without-restart',example,lambda d:d['spec'].__setitem__('adaptationScope','WORKLOAD_RECREATE'))
    invalid('unknown-root-field',example,lambda d:d.__setitem__('bundleDigest','sha256:'+'0'*64))
    invalid('unknown-nested-security-field',example,lambda d:d['spec']['failurePolicy'].__setitem__('allowSilentFallback',True))
    invalid('external-attestation-cycle-field',example,lambda d:d['spec']['attestationRequirements'].__setitem__('attestationDigest','sha256:'+'0'*64))
    invalid('arbitrary-shell',example,lambda d:d['spec']['variants'][0]['privileges'].__setitem__('arbitraryShell',True))
    invalid('arbitrary-network',example,lambda d:d['spec']['variants'][0]['privileges'].__setitem__('networkAccess','ANY'))
    invalid('cluster-read-only-delete',example,lambda d:d['spec']['variants'][0]['privileges']['kubernetesOperations'].append({'apiGroup':'','resource':'pods','verbs':['delete'],'scope':'CLUSTER_READ_ONLY'}))
    invalid('pods-exec',example,lambda d:d['spec']['variants'][0]['privileges']['kubernetesOperations'].append({'apiGroup':'','resource':'pods/exec','verbs':['create'],'scope':'BOUND_OBJECT'}))
    invalid('passed-backend-not-applicable',control,lambda d:d['spec']['compatibility'][0]['tuple'].__setitem__('backendVersion',{'state':'NOT_APPLICABLE','reason':'Synthetic invalid missing backend version.'}))
    invalid('passed-tuple-unknown',control,lambda d:d['spec']['compatibility'][0]['tuple'].__setitem__('kernelRelease',{'state':'UNKNOWN','reason':'Synthetic unknown.'}))
    invalid('invalid-digest',example,lambda d:d['spec']['sourceEvidence'][0].__setitem__('contentDigest','sha256:abc'))
    invalid('non-utc-time',example,lambda d:d['spec']['sourceEvidence'][0].__setitem__('recordedAt','2026-12-03T20:35:11+01:00'))
    invalid('impossible-calendar-time',example,lambda d:d['spec']['sourceEvidence'][0].__setitem__('recordedAt','2026-02-31T20:35:11Z'))
    for i,uri in enumerate(['http://example.com/doc','file:///etc/passwd','https://user:pass@example.com/doc','https://example.com:99999/doc','https://example..com/doc','https://-example.com/doc','https://127.0.0.1/doc','https://localhost/doc','https://example.com/%0d%0aHeader:value','https://example.com/%ZZ']):
        invalid('invalid-uri-'+str(i+1),example,lambda d,u=uri:d['spec']['sourceEvidence'][0].__setitem__('uri',u))

    for name,parser,raw in [
     ('json-duplicate-key',strict_json,'{"a":1,"a":2}'),
     ('json-nested-duplicate-key',strict_json,'{"a":{"b":1,"b":2}}'),
     ('json-nan',strict_json,'{"a":NaN}'),
     ('yaml-duplicate-key',strict_yaml,'a: 1\na: 2\n'),
     ('yaml-nested-duplicate-key',strict_yaml,'a:\n  b: 1\n  b: 2\n'),
     ('yaml-anchor-alias',strict_yaml,'a: &x [1]\nb: *x\n'),
     ('yaml-merge',strict_yaml,'a:\n  <<: {b: 1}\n'),
     ('yaml-tag',strict_yaml,'a: !!python/object/apply:os.system [id]\n'),
     ('yaml-multiple-documents',strict_yaml,'a: 1\n---\nb: 2\n'),
     ('yaml-non-string-key',strict_yaml,'1: value\n')]:
        try:parser(raw)
        except ValueError:results.append((name,'PASS'))
        else:raise AssertionError(name+' unexpectedly parsed')

    def walk(value):
        if isinstance(value,dict):
            if value.get('type') == 'object':
                require(value.get('additionalProperties') is False, 'open object schema')
            for x in value.values():walk(x)
        elif isinstance(value,list):
            for x in value:walk(x)
    walk(schema)
    results.append(('all-object-schemas-closed','PASS'))

    invalid("unknown-effect", example, lambda d: d["spec"]["logicalIR"].__setitem__("effect", "FUTURE_EFFECT"))
    invalid("unknown-api-major", example, lambda d: d.__setitem__("apiVersion", "vetomesh.security.example/v2"))
    invalid("unknown-spec-version", example, lambda d: d["spec"].__setitem__("specVersion", "2.0.0"))
    invalid("disabled-example-enabled", example, lambda d: d["spec"].__setitem__("enabled", True))
    invalid("enforce-without-artifacts", control, lambda d: d["spec"].__setitem__("artifacts", []))
    return {"scope": "schema_and_parser_tooling", "checks": len(results),
            "runtime_tests_executed": False, "semantic_validation_executed": False}


if __name__ == "__main__":
    raise SystemExit(cli(verify, "Check scenario schema and disabled design fixture (read-only)."))
