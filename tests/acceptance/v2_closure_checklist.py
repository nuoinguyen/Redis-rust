"""Exact-candidate closure checklist; never an approval or release mechanism."""
from evidence import require

FUNCTIONAL=('runtime','hardened_runtime','scaled_memory','ambiguous_ack','mixed_recovery')
SECURITY=('rustsec_content','image_scan_content','audit_lock_consistency',
          'runtime_base_signature','runtime_inventory_provenance','candidate_input_identity',
          'security_job_provenance','advisory_register_provenance')
PHYSICAL=('soak_30min','soak_raw_provenance','audited_soak_identity',
          'dataset_20gib','audited_full_scale_identity','nvme','performance_targets')
EXTERNAL=('ci_provenance','backup_enospc_ci_steps','controlled_v2_crash_ci_steps')
MANUAL=('dependency_review','v2_image_scan','manual_approval','independent_human_review',
        'deployment_security_boundary','performance_policy_authority')
STATES={'PASS','FAIL','NOT_RUN','PENDING','BLOCKED','REVIEW_REQUIRED','BLOCKED_ATTEMPT'}

def evaluate(report):
    """Call on freshly reconstructed collector output, not user-supplied approvals."""
    require(report['release_authorized'] is False,'unexpected release authorization')
    groups={}
    def group(name,keys,source):
        states={}
        for key in keys:
            item=source.get(key,'NOT_RUN')
            value=item.get('status','NOT_RUN') if isinstance(item,dict) else item
            require(type(value) is str and value in STATES,'unknown gate state: '+key)
            states[key]=value
        groups[name]=dict(status='FAIL' if 'FAIL' in states.values() else
            'PASS_CONTENT' if all(v=='PASS' for v in states.values()) else 'INCOMPLETE',
            gates=states)
    group('functional',FUNCTIONAL,report['gates'])
    group('security',SECURITY,report['gates'])
    group('physical_performance',PHYSICAL,report['gates'])
    group('ci_provenance',EXTERNAL,report['external_gates'])
    # Collector has no verified human identity, approval authority, or
    # deployment attestation. Ignore any supplied manual pass values.
    pending=dict.fromkeys(MANUAL,'PENDING')
    groups['manual']=dict(status='INCOMPLETE',gates=pending)
    issues=report['collection_errors']
    require(type(issues) is list,'invalid collection errors')
    missing=[{'group':g,'gate':k,'status':v} for g,row in groups.items()
             for k,v in row['gates'].items() if v!='PASS']
    technical=not issues and all(groups[g]['status']=='PASS_CONTENT'
                                 for g in groups if g!='manual')
    status='CONTENT_FAILURE' if any(g['status']=='FAIL' for g in groups.values()) else (
        'TECHNICAL_CONTENT_READY_FOR_REVIEW' if technical else 'BLOCKED_OR_INCOMPLETE')
    return dict(schema=1,scope='EXACT_CANDIDATE_CLOSURE_CHECKLIST_ONLY',
        candidate_sha=report['candidate_sha'],status=status,groups=groups,
        unresolved_gates=missing,collection_error_count=len(issues),
        technical_content_ready_for_review=technical,release_authorized=False,
        independent_approval='PENDING',
        caveat='Collector provenance and content checks do not establish human approval, hardware attestation or production readiness.')
