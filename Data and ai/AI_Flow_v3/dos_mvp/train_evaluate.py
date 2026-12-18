"""Train a versioned five-class candidate and evaluate both deployed baselines on independent capture days."""
from pathlib import Path
import sys, json, argparse, hashlib
import numpy as np
import pandas as pd
import joblib
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier
HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
sys.path.insert(0,str(ROOT))
from prepare_data import FEATURES,CLASSES,feature_matrix,SENTINELS

NAMES=list(CLASSES)+['DoS']
F=list(FEATURES)
ALIASES=dict(zip('Dst Port|Fwd Pkt Len Mean|TotLen Fwd Pkts|Pkt Len Mean|Pkt Len Max|Flow Byts/s|Fwd Pkt Len Max|Init Bwd Win Byts|Flow Duration|Bwd Pkt Len Mean|Fwd Pkt Len Std|Tot Fwd Pkts|Pkt Len Std|Bwd Pkts/s|Init Fwd Win Byts|Fwd Pkt Len Min|Fwd IAT Mean|Fwd IAT Min|Flow IAT Max|Fwd Seg Size Min'.split('|'),F,strict=True))

def clean(d):
    x=d[F].apply(pd.to_numeric,errors='coerce')
    ok=np.isfinite(x).all(axis=1) & (x.abs()<=np.finfo('float32').max).all(axis=1)
    for c in F:
        ok &= x[c]>=(-1 if c in SENTINELS else 0)
    for c in [*SENTINELS,'Destination Port','Total Fwd Packets','min_seg_size_forward']:
        ok &= x[c].mod(1)==0
    for c in [*SENTINELS,'Destination Port']:
        ok &= x[c]<=65535
    result=d.loc[ok].copy()
    result[F]=x.loc[ok]
    feature_matrix(result)
    return result

def key(d):
    x=d[F].astype('float32')
    return pd.util.hash_pandas_object(x.mask(x==0,0),index=False)

def score(truth,pred):
    t=np.asarray(truth);p=np.asarray(pred)
    return {name:{'n':int((t==name).sum()),'as_attack':int(((t==name)&(p!='Benign')).sum()),'as_benign':int(((t==name)&(p=='Benign')).sum()),'as_DoS':int(((t==name)&(p=='DoS')).sum()),'correct_label':int(((t==name)&(p==name)).sum())} for name in sorted(set(t))}

def run(sample):
    result={}; prepared=ROOT.parent/'Prepared'/'flows'
    def split(s):
        d=pd.read_csv(prepared/s/'features.csv',dtype={'flow_id':str}).merge(pd.read_csv(prepared/s/'labels.csv',dtype={'flow_id':str})[['flow_id','Attack_Category']],on='flow_id',validate='one_to_one')
        return d.rename(columns={'Attack_Category':'class'})
    train=split('train');test=split('test');valid=split('validation')
    old_keys=set(pd.concat([key(d) for d in (train,test,valid)]))
    candidates=[]
    raw=ROOT.parent/'Additional data'/'CIC_IDS2017_Cleaned_Full.csv'
    for c in pd.read_csv(raw,usecols=F+['Label','Source_File'],chunksize=100000):
        candidates.append(c.loc[c.Label.isin(['DoS Hulk','DoS GoldenEye','DoS slowloris','DoS Slowhttptest'])])
    dos=clean(pd.concat(candidates));dos['key']=key(dos)
    dos=dos[~dos.key.isin(old_keys)].drop_duplicates('key')
    old_keys.update(dos.key)
    # Cap each subtype before fitting so Hulk does not dominate the target.
    # Keep a locked holdout from every DoS subtype. Only the fit portion is added
    # to training, so the subtype check below is not an in-sample score.
    dos_parts=[]
    dos_holdout=[]
    for _, group in dos.groupby('Label'):
        group=group.sample(frac=1,random_state=42)
        cut=max(1,int(len(group)*.2))
        dos_holdout.append(group.iloc[:cut])
        dos_parts.append(group.iloc[cut:].head(8000))
    dos_holdout=pd.concat(dos_holdout,ignore_index=True)
    dos=pd.concat(dos_parts,ignore_index=True)
    result['DoS_training_sources']=dos.groupby(['Source_File','Label']).size().to_string()
    train=pd.concat([train,dos.assign(**{'class':'DoS'})],ignore_index=True)
    baseline=joblib.load(ROOT/'models/multiclass_xgboost.joblib')['model']
    binary=joblib.load(ROOT/'models/xgboost.joblib')['model']
    y=train['class'].map(NAMES.index)
    params=baseline.get_params();params.update(num_class=5,n_jobs=4)
    model=XGBClassifier(**params)
    model.fit(train[F],y,sample_weight=compute_sample_weight('balanced',y))
    joblib.dump({'model':model,'classes':NAMES,'features':F},HERE/'five_class.joblib',compress=3)
    def compare(d):
        return {'old_binary':score(d['class'],np.where(binary.predict(d[F])==1,'Attack','Benign')),'old_multiclass':score(d['class'],np.array(CLASSES)[baseline.predict(d[F])]),'new_multiclass':score(d['class'],np.array(NAMES)[model.predict(d[F])])}
    result['internal_regression']=compare(test)
    frames=[];sanity=[]; ratechecks={}
    for hdr in sorted(sample.glob('*.header')):
        cols=hdr.read_text().strip().split(',')
        chunks=[pd.read_csv(f,names=cols) for f in sorted(sample.glob(hdr.name[:-7]+'.*.part'))]
        day=pd.concat(chunks,ignore_index=True).rename(columns=ALIASES)
        # Algebraic unit check: bytes per second from bytes and duration in microseconds.
        num=lambda col:pd.to_numeric(day[col],errors='coerce')
        rate=(num('Total Length of Fwd Packets')+num('TotLen Bwd Pkts'))*1e6/num('Flow Duration')
        mask=(rate>0)&np.isfinite(rate)&np.isfinite(num('Flow Bytes/s'))
        ratechecks[hdr.name]=float(np.isclose(rate[mask],num('Flow Bytes/s')[mask],rtol=.001).mean())
        day['day']=hdr.name.split('_')[0];frames.append(day)
    assert len(frames)==3 and min(ratechecks.values())>.99,ratechecks
    ext=pd.concat(frames,ignore_index=True)
    result['external_raw_labels']=ext.Label.value_counts().to_dict();result['rate_consistency_fraction']=ratechecks
    mapping={'Benign':'Benign','DoS attacks-GoldenEye':'DoS','DoS attacks-Slowloris':'DoS','FTP-BruteForce':'Brute Force','SSH-Bruteforce':'Brute Force','Brute Force -Web':'Web Exploitation','Brute Force -XSS':'Web Exploitation','SQL Injection':'Web Exploitation'}
    ext['class']=ext.Label.map(mapping);ext=ext.dropna(subset=['class']);result['supported_before_validation']=len(ext)
    ext=clean(ext);result['valid']=len(ext);ext['key']=key(ext)
    ext=ext[~ext.key.isin(old_keys)];result['after_overlap_filter']=len(ext)
    conflict=ext.groupby('key')['class'].transform('nunique')>1
    ext=ext[~conflict].drop_duplicates('key')
    for source,d in [('training',train),('external',ext)]:
        stats=d[d['class']=='Benign'][F].agg(['min','median','max']).T
        stats['source']=source;sanity.append(stats)
    pd.concat(sanity).to_csv(HERE/'benign_feature_ranges.csv')
    result['external']=compare(ext)
    holdout=dos_holdout.drop(columns=['key'],errors='ignore').assign(**{'class':'DoS'})
    result['dos_locked_holdout']=compare(holdout)
    result['evaluated_days']=ext.groupby(['day','Label']).size().to_string()
    (HERE/'evaluation.json').write_text(json.dumps(result,indent=2))
    print(json.dumps(result['external']))
if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('sample_directory',type=Path)
    run(parser.parse_args().sample_directory)
