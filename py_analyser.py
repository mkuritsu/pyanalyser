import argparse
import ast
import json
import typing
import logging
import os


LOGGER = logging.getLogger()


class Pattern:
    # Defines a vulnerability pattern 
    vulnerability: str
    sources: list[str]
    sanitizers: list[str]
    sinks: list[str]
    implicit: bool

    def __init__(
        self,
        vulnerability: str,
        sources: list[str],
        sanitizers: list[str],
        sinks: list[str],
        implicit: bool,
    ):
        self.vulnerability = vulnerability
        self.sources = sources
        self.sanitizers = sanitizers
        self.sinks = sinks
        self.implicit = implicit

    def is_source(self, name: str) -> bool:
        return name in self.sources

    def is_sanitizer(self, name: str) -> bool:
        return name in self.sanitizers

    def is_sink(self, name: str) -> bool:
        return name in self.sinks


# Type def representing a flow as a list
FlowList = list[str | list[list[str | int]]] # e.g., ["explicit", [["sanitize_func", 10], ["another_sanitizer", 15]]]


class Flow:
    # Represents a data flow from source to sink, with possible sanitizers applied
    is_implicit: bool 
    _sanitizers: set[tuple[str, int]] # set of (sanitizer_name, line)

    def __init__(self, is_implicit: bool = False):
        self.is_implicit = is_implicit
        self._sanitizers = set()

    def add_sanitizer(self, name: str, line: int):
        self._sanitizers.add((name, line))

    def copy(self) -> "Flow":
        new_flow = Flow(self.is_implicit)
        new_flow._sanitizers = self._sanitizers.copy()
        return new_flow

    def to_list(self) -> FlowList:
        flow_type = "implicit" if self.is_implicit else "explicit"
        return [flow_type, [[s, l] for s, l in self._sanitizers]]

    def __str__(self) -> str:
        return "->".join(f"{str(x)}" for x in self._sanitizers)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Flow):
            return False
        return self.is_implicit == other.is_implicit and self._sanitizers == other._sanitizers


class Label:
    # Represents the taint label of a variable for a specific vulnerability
    source_flows: dict[tuple[str, int], list[Flow]] # mapping from (source_name, source_line) to list[Flows] // src -> list flows

    def __init__(self) -> None:
        self.source_flows = {}

    def add_source(self, source_name: str, source_line: int, is_implicit: bool = False):
        name_ln = (source_name, source_line)
        if name_ln not in self.source_flows:
            self.source_flows[name_ln] = []
        flow = Flow(is_implicit)
        if flow not in self.source_flows[name_ln]:
            self.source_flows[name_ln].append(flow)

    def add_sanitizer(self, source_key: tuple[str, int], sanitizer_name: str, line: int):
        if source_key in self.source_flows:
            for flow in self.source_flows[source_key]:
                flow.add_sanitizer(sanitizer_name, line)

    def get_flows_for_source(self, source_key: tuple[str, int]) -> list[Flow]:
        return self.source_flows.get(source_key, [])

    def get_all_sources(self) -> list[tuple[str, int]]:
        return list(self.source_flows.keys())

    def merge(self, other: "Label") -> "Label":
        new = self.copy()
        for source_key, flows in other.source_flows.items():
            if source_key not in new.source_flows:
                new.source_flows[source_key] = []
            for flow in flows:  # dont add duplicates
                flow_copy = flow.copy()
                if flow_copy not in new.source_flows[source_key]:
                    new.source_flows[source_key].append(flow_copy)
        return new

    def copy(self) -> "Label":
        new_label = Label()
        for source_key, flows in self.source_flows.items():
            new_label.source_flows[source_key] = [f.copy() for f in flows]
        return new_label

    def set_implicit(self) -> None:
        for flows in self.source_flows.values():
            for flow in flows:
                flow.is_implicit = True

    def __str__(self) -> str:
        return "{" + ",".join([f"{k}: " + ",".join(str(f) for f in v) for k, v in self.source_flows.items()]) + "}"

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Label):
            return False
        if self.source_flows.keys() != other.source_flows.keys():
            return False
        for source_key in self.source_flows:
            self_flows = self.source_flows[source_key]
            other_flows = other.source_flows[source_key]
            if len(self_flows) != len(other_flows):
                return False
            for f1, f2 in zip(self_flows, other_flows):
                if f1 != f2:
                    return False
        return True


class MultiLabel:
    # Represents the taint labels of a variable for multiple vulnerabilities
    _labels: dict[str, Label] # mapping from vulnerability_name to Label // vuln_name -> Label
    is_partially_defined: bool # where the variable is partially defined (in branches)

    def __init__(self, is_partially_defined: bool = False) -> None:
        self._labels = {}
        self.is_partially_defined = is_partially_defined

    def get_label(self, vuln_name: str) -> Label:
        if vuln_name not in self._labels:
            self._labels[vuln_name] = Label()
        return self._labels[vuln_name]

    def get_all_labels(self) -> dict[str, Label]:
        return self._labels

    def add_label(self, vuln_name: str, label: Label) -> None:
        if vuln_name not in self._labels:
            self._labels[vuln_name] = Label()
        self._labels[vuln_name] = self._labels[vuln_name].merge(label)

    def merge(self, other: "MultiLabel") -> "MultiLabel":
        # Merge two MultiLabels, combining their labels and partially defined status
        new = self.copy()
        new.is_partially_defined = self.is_partially_defined or other.is_partially_defined # if either is partially defined, result is too
        for vuln_name, label in other._labels.items():
            if vuln_name not in new._labels:
                new._labels[vuln_name] = Label()
            new._labels[vuln_name] = new._labels[vuln_name].merge(label)
        return new

    def copy(self) -> "MultiLabel":
        new = MultiLabel()
        new.is_partially_defined = self.is_partially_defined
        for vuln_name, label in self._labels.items():
            new.add_label(vuln_name, label.copy())
        return new

    def is_tainted(self, vuln_name: str) -> bool:
        # Check if the variable is tainted for a specific vulnerability
        if self.is_partially_defined:
            return True
        if vuln_name not in self._labels:
            return False
        return len(self._labels[vuln_name].get_all_sources()) > 0

    def set_implicit(self) -> None:
        # Set all flows in all labels to implicit
        for label in self._labels.values():
            label.set_implicit()

    def __str__(self) -> str:
        return "{" + ",".join([f"{v}: {str(labels)}" for v, labels in self._labels.items()]) + "}"

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, MultiLabel):
            return False
        if self.is_partially_defined != other.is_partially_defined:
            return False
        if self._labels.keys() != other._labels.keys():
            return False
        for vuln_name in self._labels:
            if self._labels[vuln_name] != other._labels[vuln_name]:
                return False
        return True


# Type def representing a mapping from variable names to their MultiLabels // variable_name -> MultiLabel
MultiLabeling = dict[str, MultiLabel]


class Vulnerability:
    # Represents a detected vulnerability instance (vulnerability_name, source, sink, flows)
    vulnerability: str
    source: tuple[str, int]
    sink: tuple[str, int]
    flows: list[Flow]

    def __init__(
        self,
        vulnerability: str,
        source: tuple[str, int],
        sink: tuple[str, int],
        flows: list[Flow],
    ):
        self.vulnerability = vulnerability
        self.source = source
        self.sink = sink
        self.flows = flows

    def to_dict(self) -> dict[str, str | list[str | int] | list[FlowList]]:
        return {
            "vulnerability": self.vulnerability,
            "source": list(self.source),
            "sink": list(self.sink),
            "flows": [f.to_list() for f in self.flows],
        }

    def eq_without_id(self, other: "Vulnerability") -> bool:
        return self.source == other.source and self.sink == other.sink and self.flows == other.flows

    def __str__(self) -> str:
        return f"{{ vuln: {self.vulnerability} }}"


class Report:
    # Represents the analysis report containing all detected vulnerabilities
    vulnerabilities: dict[str, list[Vulnerability]] # mapping from vulnerability_name to list of Vulnerability instances // vuln_name -> [Vulnerability]

    def __init__(self) -> None:
        self.vulnerabilities = {}

    def add_vulnerability(self, vuln: Vulnerability):
        name = vuln.vulnerability
        if name not in self.vulnerabilities:
            self.vulnerabilities[name] = []

        for existing in self.vulnerabilities[name]:
            if vuln.eq_without_id(existing):
                return

        count = len(self.vulnerabilities[name]) + 1
        vuln.vulnerability = f"{vuln.vulnerability}_{count}"
        self.vulnerabilities[name].append(vuln)

    def to_json_str(self) -> str:
        vulns: list[Vulnerability] = []
        for _, v in self.vulnerabilities.items():
            vulns.extend(v)
        return json.dumps([v.to_dict() for v in vulns], indent=4)


def get_func_name(func_node: ast.expr) -> str:
    # Extract the function name from a function AST.Call node
    if isinstance(func_node, ast.Name):
        return func_node.id
    if isinstance(func_node, ast.Attribute):
        return func_node.attr
    raise ValueError


def get_var_name(node: ast.Name | ast.Attribute) -> str:
    # Extract the variable name from a variable AST.Name or AST.Attribute node
    if isinstance(node, ast.Name):
        return node.id
    return node.attr


class Analyser:
    # Analyser class that performs static analysis on a Python AST slice
    _slice: ast.Module
    _patterns: list[Pattern]

    def __init__(
        self,
        slice: ast.Module,
        patterns: list[Pattern],
    ) -> None:
        self._slice = slice
        self._patterns = patterns

    def analyse(self) -> Report:
        # Perform the analysis and return the report
        report = Report()
        state = MultiLabeling()
        pc = MultiLabel() # program counter multilabel (implicit flows)
        _ = self._traverse_ast(self._slice.body, state, report, pc)
        return report

    def _traverse_ast(self, nodes: list[ast.stmt], state: MultiLabeling, report: Report, pc: MultiLabel) -> MultiLabeling:
        # Traverse the AST nodes and update the state accordingly
        for node in nodes:
            if isinstance(node, ast.Assign): 
                self._process_assign(node, state, report, pc)
            elif isinstance(node, ast.Expr):
                _ = self._process_expr(node.value, state, report, pc)
            elif isinstance(node, ast.If):
                self._process_if(node, state, report, pc)
            elif isinstance(node, ast.While):
                self._process_while(node, state, report, pc)
            elif isinstance(node, ast.For):
                self._process_for(node, state, report, pc)
            else:
                raise NotImplementedError(f"AST node type ({type(node)}) not supported")

        return state

    def _process_assign(self, node: ast.Assign, state: MultiLabeling, report: Report, pc: MultiLabel) -> None:
        # Process an assignment AST node and update the state
        
        multilabel = self._process_expr(node.value, state, report, pc) # right-hand side
        multilabel = multilabel.merge(pc) # consider pc for assignments

        for target in node.targets: # left-hand side
            if isinstance(target, ast.Name): # e.g., variable
                state[target.id] = multilabel.copy() # assign the multilabel to the variable
                LOGGER.debug(f"{target.id} = {state[target.id]}")
                self._check_and_report_vulnerability(node, target.id, state[target.id], report) 

            elif isinstance(target, ast.Attribute): # e.g., object.attribute
                state[target.attr] = multilabel.copy()
                LOGGER.debug(f"{target.attr} = {state[target.attr]}")
                self._check_and_report_vulnerability(node, target.attr, state[target.attr], report)
                if isinstance(target.value, ast.Name): # object.attribute
                    if target.value.id in state: # merge with existing object multilabel
                        attr_multilabel = state[target.value.id].merge(multilabel)
                        state[target.value.id] = attr_multilabel
                        LOGGER.debug(f"{target.value.id} = {state[target.value.id]}")
                    else: # new object
                        attr_multilabel = multilabel
                    self._check_and_report_vulnerability(node, target.value.id, attr_multilabel, report)
                else:
                    raise ValueError(f"Unkown AST node type inside attribute: {type(target.value).__name__}")

            elif isinstance(target, ast.Subscript): # e.g., list[index]
                if isinstance(target.value, (ast.Name, ast.Attribute)):
                    name = get_var_name(target.value)
                    multilabel = multilabel.merge(self._process_expr(target, state, report, pc))
                    state[name] = multilabel
                    LOGGER.debug(f">Subscript name: {name}")
                    self._check_and_report_vulnerability(node, name, state[name], report)
                else:
                    raise ValueError(f"Unkown AST node type inside subscript: {type(target.value).__name__}")

            else:
                raise ValueError(f"Unknown AST node type for process_assign: {type(target).__name__}")

    def _compute_name_multilabel(self, name: str, node: ast.expr, state: MultiLabeling, is_func_call: bool) -> MultiLabel:
       # Compute the MultiLabel for a variable/function name
       
        multilabel = MultiLabel()
        for p in [p for p in self._patterns if p.is_source(name)]: 
            label = Label()
            label.add_source(name, node.lineno)
            multilabel.add_label(p.vulnerability, label)
        if name in state:
            multilabel = multilabel.merge(state[name])
        if not is_func_call and (name not in state or state[name].is_partially_defined): # treat as source if variable is partially defined
            label = Label()
            label.add_source(name, node.lineno)
            for p in self._patterns:
                multilabel.add_label(p.vulnerability, label.copy())
        return multilabel

    def _process_expr(self, node: ast.expr, state: MultiLabeling, report: Report, pc: MultiLabel, is_func_call: bool = False) -> MultiLabel:
        if isinstance(node, ast.Constant):
            return MultiLabel()

        elif isinstance(node, ast.UnaryOp): 
            return self._process_expr(node.operand, state, report, pc)

        elif isinstance(node, ast.BinOp):
            left = self._process_expr(node.left, state, report, pc)
            right = self._process_expr(node.right, state, report, pc)
            return left.merge(right)

        elif isinstance(node, ast.BoolOp):
            multilabel = MultiLabel()
            for value in node.values:
                multilabel = multilabel.merge(self._process_expr(value, state, report, pc))
            return multilabel

        elif isinstance(node, ast.Compare):
            left = self._process_expr(node.left, state, report, pc)
            right = MultiLabel()
            for cmp in node.comparators:
                right = right.merge(self._process_expr(cmp, state, report, pc))
            return left.merge(right)

        elif isinstance(node, ast.Name):
            return self._compute_name_multilabel(node.id, node, state, is_func_call)

        elif isinstance(node, ast.Attribute):
            attr = self._compute_name_multilabel(node.attr, node, state, is_func_call)
            value = self._process_expr(node.value, state, report, pc)
            return attr.merge(value)

        elif isinstance(node, ast.Subscript):
            value = self._process_expr(node.value, state, report, pc)
            slice = self._process_expr(node.slice, state, report, pc)
            return value.merge(slice)

        elif isinstance(node, ast.Call):
            multilabel = MultiLabel()
            func_name = get_func_name(node.func)
            for arg in node.args: # process each argument of the function call
                arg_multilabel = self._process_expr(arg, state, report, pc)
                multilabel = multilabel.merge(arg_multilabel)
            multilabel = multilabel.merge(pc)
            self._check_and_report_vulnerability(node, func_name, multilabel, report)

            for p in [p for p in self._patterns if p.is_source(func_name)]: # add function as source if it is defined as such in patterns
                label = Label()
                label.add_source(func_name, node.lineno)
                multilabel.add_label(p.vulnerability, label)

            for p in [p for p in self._patterns if p.is_sanitizer(func_name)]: # add function as sanitizer if it is defined as such in patterns
                label = multilabel.get_label(p.vulnerability)
                for key in label.source_flows.keys():
                    label.add_sanitizer(key, func_name, node.lineno)

            func_ml = self._process_expr(node.func, state, report, pc, is_func_call=True)
            multilabel = multilabel.merge(func_ml)
            return multilabel

        elif isinstance(node, ast.IfExp): 
            test_multilabel = self._process_expr(node.test, state, report, pc)
            test_multilabel.set_implicit()
            new_pc = pc.merge(test_multilabel) 
            body_ml = self._process_expr(node.body, state, report, new_pc)
            else_ml = self._process_expr(node.orelse, state, report, new_pc)
            return body_ml.merge(else_ml).merge(test_multilabel)

        else:
            raise ValueError(f"Unknown AST node type for compute_multilabel: {type(node)}")

    def _process_if(self, node: ast.If, state: MultiLabeling, report: Report, pc: MultiLabel) -> None:
        # Process an if statement AST node and update the state
        
        test_multilabel = self._process_expr(node.test, state, report, pc) # condition expression
        test_multilabel.set_implicit()

        original_vars = state.keys() # track original variables before branching
        new_pc = pc.merge(test_multilabel)
        then_state = self._traverse_ast(node.body, state.copy(), report, new_pc)
        else_state = self._traverse_ast(node.orelse, state.copy(), report, new_pc)

        for var in then_state.keys() | else_state.keys(): # merge then and else states
            partially_defined = var not in original_vars and (var not in then_state or var not in else_state)
            if var not in state:
                state[var] = MultiLabel(is_partially_defined=partially_defined)

            if var not in else_state:
                ml = then_state[var]
            elif var not in then_state:
                ml = else_state[var]
            else:
                ml = then_state[var].merge(else_state[var])
            state[var] = state[var].merge(ml)

    def _process_while(self, node: ast.While, state: MultiLabeling, report: Report, pc: MultiLabel) -> None:
        # Process a while loop AST node and update the state
        
        seen_states: list[MultiLabeling] = []
        current_state = state.copy()
        while True: # simulate loop iterations until state stabilizes
            if current_state in seen_states:
                break
            seen_states.append(current_state.copy())
            test_multilabel = self._process_expr(node.test, current_state, report, pc)
            test_multilabel.set_implicit()
            pc = pc.merge(test_multilabel)
            new_state = self._traverse_ast(node.body, current_state.copy(), report, pc)
            current_state = new_state
        for var in set(state.keys()) | set(current_state.keys()): # merge states after loop
            if var in state and var in current_state:
                state[var] = state[var].merge(current_state[var])
            elif var in current_state:
                state[var] = current_state[var]

    def _process_for(self, node: ast.For, state: MultiLabeling, report: Report, pc: MultiLabel) -> None:
        # Process a for loop AST node and update the state
        
        if not isinstance(node.target, (ast.Name, ast.Attribute)): # only support simple variable targets
            raise NotImplementedError("target not supported!")

        iter_multilabel = self._process_expr(node.iter, state, report, pc)

        # the for is explicit, but inside is implicit
        current_state = state.copy()
        current_state[get_var_name(node.target)] = iter_multilabel.copy()
        iter_multilabel.set_implicit()
        new_pc = pc.merge(iter_multilabel)

        seen_states: list[MultiLabeling] = []
        while True:
            if current_state in seen_states:
                break
            seen_states.append(current_state.copy())
            new_state = self._traverse_ast(node.body, current_state.copy(), report, new_pc)
            current_state = new_state
        for var in set(state.keys()) | set(current_state.keys()):
            if var in state and var in current_state:
                state[var] = state[var].merge(current_state[var])
            elif var in current_state:
                state[var] = current_state[var]

    def _check_and_report_vulnerability(self, node: ast.stmt | ast.expr, name: str, multilabel: MultiLabel, report: Report) -> None:
        # Check if the variable/function is a sink and report vulnerabilities if found
        for p in self._patterns:
            if p.is_sink(name) and multilabel.is_tainted(p.vulnerability):
                label = multilabel.get_label(p.vulnerability)
                for source, flows in label.source_flows.items():
                    flows = [f for f in flows if p.implicit or (not p.implicit and not f.is_implicit)]
                    if flows:
                        vuln = Vulnerability(p.vulnerability, source, (name, node.lineno), flows)
                        LOGGER.debug(f"vulnerability found: {vuln}")
                        report.add_vulnerability(vuln)


def load_patterns(pattern_file: str) -> list[Pattern]:
    # Load vulnerability patterns from a JSON file
    def pattern_hook(dct: dict[str, object]) -> Pattern:
        # Convert a dictionary to a Pattern object
        return Pattern(
            vulnerability=typing.cast(str, dct["vulnerability"]),
            sources=typing.cast(list[str], dct["sources"]),
            sanitizers=typing.cast(list[str], dct["sanitizers"]),
            sinks=typing.cast(list[str], dct["sinks"]),
            implicit=typing.cast(str, dct["implicit"]) == "yes",
        )

    with open(pattern_file, "r") as f:
        return typing.cast(
            list[Pattern],
            json.load(f, object_hook=pattern_hook),
        )


def parse_cli_args() -> argparse.Namespace:
    # Parse command line arguments
    # Flags:
    #   --print-ast-only: only print the AST of the python slice
    #   --verbose: print execution logs
    #   --print: print the report to stdout instead of file
    parser = argparse.ArgumentParser(prog="py_analyser")
    parser.usage = f"{parser.prog} <slice> <pattern> [OPTIONS]"
    _ = parser.add_argument("slice", help="The python slice to analyse")
    _ = parser.add_argument("pattern", nargs="?", help="The vulnerability patterns to check")
    _ = parser.add_argument(
        "--print-ast-only",
        help="If the program should only print the AST of the python slice",
        action="store_true",
    )
    _ = parser.add_argument(
        "--verbose",
        help="If the program should print execution logs",
        action="store_true",
    )
    _ = parser.add_argument("--print", help="If the program should print to stdout instead of file", action="store_true")
    args = parser.parse_args()
    if typing.cast(str | None, args.pattern) is None and not typing.cast(bool, args.print_ast_only):
        parser.error("the following arguments are required: pattern (unless --print-ast-only is used)")
    return args


def main():
    args = parse_cli_args()
    log_level = logging.DEBUG if typing.cast(bool, args.verbose) else logging.ERROR
    logging.basicConfig(level=log_level, format="[%(levelname)s] %(funcName)s:%(lineno)d > %(message)s")

    with open(typing.cast(str, args.slice), "r") as f:
        python_ast = ast.parse(f.read())
    if typing.cast(bool, args.print_ast_only):
        print(ast.dump(python_ast, indent=4))
        return
    patterns = load_patterns(typing.cast(str, args.pattern))
    analyzer = Analyser(python_ast, patterns)
    report = analyzer.analyse()
    if typing.cast(bool, args.print):
        print(report.to_json_str())
        return

    output_dir = "./output"
    os.makedirs(output_dir, exist_ok=True)
    slice_name = os.path.basename(typing.cast(str, args.slice))
    output_file = os.path.join(output_dir, slice_name.replace(".py", ".output.json"))
    with open(output_file, "w") as f:
        print(report.to_json_str(), file=f)


if __name__ == "__main__":
    main()
