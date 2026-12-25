import sqlite3,sys,json
c=sqlite3.connect('file:'+sys.argv[1]+'?mode=ro',uri=True); t=[r[0] for r in c.execute("select name from sqlite_master where type='table' and name not like 'sqlite_%' order by 1")]
print(json.dumps({n:c.execute(f'select count(*) from "{n}"').fetchone()[0] for n in t}))
