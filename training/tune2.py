import pandas as pd, json
from sklearn.metrics import confusion_matrix

df = pd.read_csv('data/scores.csv')
y_true  = df['label'].values
y_score = df['score'].values

best = None
for tau_int in range(-700, -300, 1):
    tau = tau_int / 1000
    preds = (y_score < tau).astype(int)
    cm = confusion_matrix(y_true, preds)
    if cm.shape != (2,2): continue
    tn,fp,fn,tp = cm.ravel()
    tpr = tp/(tp+fn) if (tp+fn)>0 else 0
    fpr = fp/(fp+tn) if (fp+tn)>0 else 0
    if fpr <= 0.20 and (best is None or tpr > best['tpr']):
        best = {'tau':tau,'tpr':tpr,'fpr':fpr,'tp':tp,'fp':fp,'tn':tn,'fn':fn}

print('Best tau with FPR<=20%:')
print('  tau=%.3f  TPR=%.1f%%  FPR=%.1f%%' % (best['tau'], best['tpr']*100, best['fpr']*100))
print('  TP=%d  FP=%d  TN=%d  FN=%d' % (best['tp'],best['fp'],best['tn'],best['fn']))

for path in ['data/threshold.json',
             r'C:\Users\brian\Desktop\phishingguard\extension\model.json']:
    try:
        with open(path) as f: d=json.load(f)
        d['threshold'] = best['tau']
        with open(path,'w') as f:
            sep = (',',':') if 'trees' in d else None
            ind = None if 'trees' in d else 2
            json.dump(d,f,separators=sep,indent=ind)
        print('  Updated %s' % path)
    except Exception as e:
        print('  Could not update %s: %s' % (path,e))
