import ast,pathlib,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
class GuestFixtureSyntaxTests(unittest.TestCase):
 def test_embedded_guest_programs_compile_before_starting_vms(self):
  programs=0
  for name in ['test_iso_install.py','test_dashboard_maintenance.py']:
   tree=ast.parse((ROOT/'tools'/name).read_text(encoding='utf-8-sig'))
   for node in ast.walk(tree):
    if isinstance(node,ast.Assign)and any(isinstance(target,ast.Name)and target.id=='code'for target in node.targets)and isinstance(node.value,ast.Constant)and isinstance(node.value.value,str):
     compile(node.value.value,name+' embedded guest','exec');programs+=1
  self.assertGreaterEqual(programs,3)
if __name__=='__main__':unittest.main()
