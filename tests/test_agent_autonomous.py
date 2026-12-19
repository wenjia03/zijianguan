import sys, json
sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent))
from _fixtures import C2_HOST, CENTER_SHADOW, SPOOF_HOST  # noqa: E402
from pathlib import Path
from zjg.ops import Catalog, Workspace
from zjg import recipes, jev, profile, agent
from zjg.llm import Turn, ToolCall
recipes.BOOK=recipes.RecipeBook(Path('recipes/builtin.yaml'),Path('/tmp/custom_recipes'))
import shutil; shutil.copy('config/catalog.base.yaml','/tmp/catalog_test.yaml')
cat=Catalog(Path('data/raw'),Path('/tmp/catalog_test.yaml'),Path('recipes'))

class Fake:
    """按脚本回放工具调用；每一步可读取上一步工具结果来决定参数（模拟 LLM 读证据）。"""
    def __init__(self): self.i=0; self.last=[]
    def start(self, system, tools, user): self.tools=tools; assert any(t['name']=='jev_decide' for t in tools)
    def add_tool_results(self, r, reminder=None): self.last=[json.loads(x["content"]) for x in r]
    def compact(self, k): return 0
    def add_user(self, t): pass
    def step(self, allowed=None):
        self.i+=1; L=self.last; ip=SPOOF_HOST
        tc=lambda n,a: ToolCall(f"c{self.i}_{n}", n, a)
        if self.i==1: return Turn(text="先看数据源", tool_calls=[tc('list_sources',{})])
        if self.i==2: return Turn(tool_calls=[tc('sniff_source',{'source':'dhcp_ipam'}), tc('parse',{'source':'nope','format':'csv'})])  # 第二个故意出错
        if self.i==3:
            assert 'error' in L[1], L[1]
            return Turn(tool_calls=[tc('parse',{'source':'dhcp_ipam','format':'xml','options':{'record_tag':'event'},'limit':3})])
        if self.i==4:
            steps=[{'op':'parse','args':{'source':'dhcp_ipam','format':'xml','options':{'record_tag':'event'}},'as':'raw'},
                   {'op':'rename','args':{'input':'$raw','mapping':{'AssignedIP':'ip','ClientMAC':'mac','Hostname':'hostname','Opt55':'dhcp_opt55','Opt60':'dhcp_opt60','EventTime':'ts'}},'as':'r'},
                   {'op':'cast','args':{'input':'$r','columns':{'ts':'epoch_ms'}},'as':'out'}]
            return Turn(tool_calls=[tc('register_view',{'kind':'dhcp','source':'dhcp_ipam','steps':steps})])
        if self.i==5:
            return Turn(tool_calls=[tc('run_recipe',{'name':n,'params':{'ip':ip}}) for n in agent.ITEMS])
        if self.i==6:
            self.R={r['recipe']:r['results'] for r in L}
            # 自组装：凌晨外联 → 保存为新配方
            steps=[{'op':'load','args':{'kind':'session','where':[{'col':'src_ip','op':'==','value':'${ip}'}]},'as':'o'},
                   {'op':'derive','args':{'input':'$o','column':'night','fn':'is_night'},'as':'o2'},
                   {'op':'filter','args':{'input':'$o2','where':[{'col':'night','op':'==','value':True}]},'as':'n'},
                   {'op':'group_agg','args':{'input':'$n','aggs':{'night_sessions':'count:ts','night_peers':'nunique:dst_ip'}},'report':True,'label':'夜间外联'}]
            return Turn(tool_calls=[tc('save_recipe',{'name':'night_outbound','title':'夜间外联','item':'2.x','params':{'ip':{'required':True}},'steps':steps,'test_params':{'ip':ip}}),
                                    tc('run_recipe',{'name':'night_outbound','params':{'ip':ip}})])
        if self.i==7:
            ws=self.ws; self.f, self.ev = agent.extract_features(ws, ip, self.R)
            return Turn(tool_calls=[tc('jev_decide',{'state':'test','features':self.f,'presets':list(jev.PRESETS)})])
        if self.i==8:
            self.j=L[0]
            p=agent.compose_profile(self.ws, ip, self.R, self.f, self.ev, self.j['decisions'], self.j['evidence'])
            p['metrics'].append({'name':'编造数值','value':12345.678,'evidence':p['metrics'][0]['evidence']})
            p['summary']+=' [D9999]'
            self.p=p
            return Turn(tool_calls=[tc('submit_profile',p)])
        if self.i==9:
            assert L[0]['accepted'] is False, L[0]; print('校验器打回:', L[0]['errors'])
            self.p['metrics'].pop(); self.p['summary']=self.p['summary'].replace(' [D9999]','')
            return Turn(tool_calls=[tc('submit_profile',self.p)])
        return Turn(text="完成")

ws=Workspace(cat); f=Fake(); f.ws=ws; evs=[]
p=agent.run_llm_agent(ws, f, SPOOF_HOST, evs.append)
print('accepted:', bool(p), p and p['risk'])
print('events:', {t: sum(1 for e in evs if e['type']==t) for t in set(e['type'] for e in evs)})
print('errors:', [e for e in evs if e['type']=='error'])
print('custom recipe saved:', list(Path('/tmp/custom_recipes').glob('*.yaml')))
print('dhcp view registered:', 'dhcp' in cat.views)
