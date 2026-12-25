//! One walk over the program in source order. Statements change which variables are
//! tainted; everything inside them is searched for sinks. A nested function starts with
//! what is tainted where it is written, without the names of its parameters.

use std::collections::HashSet;

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_span::Span;
use oxc_syntax::scope::ScopeFlags;
use waysafe_core::finding::finding_id;
use waysafe_core::types::*;
use waysafe_core::util::collate::locale_compare;
use waysafe_core::util::text::utf16_prefix;

use crate::rules::{self, Arguments, Rule};
use crate::source::Source;
use crate::taint::{Origin, Taint, called_member, receiver_name};

pub fn run(program: &Program, text: &str, path: &str, scanner: &str) -> Vec<Finding> {
    let mut scan = Scan { source: Source::new(text), path, scanner, findings: vec![] };
    scan.statements(&program.body, &mut Taint::default());
    let mut findings = scan.findings;
    let mut seen = HashSet::new();
    findings.retain(|f| seen.insert(f.id.clone()));
    let line = |f: &Finding| f.sink_location().map_or(0, |(_, line)| line);
    findings.sort_by(|a, b| line(a).cmp(&line(b)).then_with(|| locale_compare(&a.id, &b.id)));
    findings
}

struct Scan<'s> {
    source: Source<'s>,
    path: &'s str,
    scanner: &'s str,
    findings: Vec<Finding>,
}

impl Scan<'_> {
    fn statements<'a>(&mut self, statements: &[Statement<'a>], taint: &mut Taint<'a>) {
        for statement in statements {
            self.statement(statement, taint);
        }
    }

    /// The body of an `if` or a loop. A block there has no scope of its own.
    fn body<'a>(&mut self, body: &Statement<'a>, taint: &mut Taint<'a>) {
        match body {
            Statement::BlockStatement(block) => self.statements(&block.body, taint),
            other => self.statement(other, taint),
        }
    }

    fn statement<'a>(&mut self, statement: &Statement<'a>, taint: &mut Taint<'a>) {
        match statement {
            Statement::BlockStatement(block) => {
                let mut inner = taint.clone();
                self.statements(&block.body, &mut inner);
                taint.merge(&[inner], true);
            }
            Statement::IfStatement(it) => {
                self.inspect(taint).visit_expression(&it.test);
                let mut branches = vec![taint.clone()];
                self.body(&it.consequent, &mut branches[0]);
                if let Some(alternate) = &it.alternate {
                    let mut other = taint.clone();
                    self.body(alternate, &mut other);
                    branches.push(other);
                }
                taint.merge(&branches, it.alternate.is_some());
            }
            Statement::SwitchStatement(it) => {
                self.inspect(taint).visit_expression(&it.discriminant);
                let mut branches = vec![];
                for case in &it.cases {
                    if let Some(test) = &case.test {
                        self.inspect(taint).visit_expression(test);
                    }
                    let mut branch = taint.clone();
                    self.statements(&case.consequent, &mut branch);
                    branches.push(branch);
                }
                taint.merge(&branches, it.cases.iter().any(|case| case.test.is_none()));
            }
            Statement::ForStatement(it) => {
                let mut inner = taint.clone();
                if let Some(init) = &it.init {
                    if let ForStatementInit::VariableDeclaration(variables) = init {
                        self.declare(variables, &mut inner);
                    }
                    self.inspect(&inner).visit_for_statement_init(init);
                }
                for expression in it.test.iter().chain(&it.update) {
                    self.inspect(&inner).visit_expression(expression);
                }
                self.body(&it.body, &mut inner);
                taint.merge(&[inner], false);
            }
            Statement::ForInStatement(it) => self.for_each(&it.left, &it.right, &it.body, taint),
            Statement::ForOfStatement(it) => self.for_each(&it.left, &it.right, &it.body, taint),
            Statement::WhileStatement(it) => self.repeat(&it.test, &it.body, taint),
            Statement::DoWhileStatement(it) => self.repeat(&it.test, &it.body, taint),
            Statement::TryStatement(it) => {
                let mut branches = vec![taint.clone()];
                self.statements(&it.block.body, &mut branches[0]);
                if let Some(handler) = &it.handler {
                    let mut caught = taint.clone();
                    self.statements(&handler.body.body, &mut caught);
                    branches.push(caught);
                }
                taint.merge(&branches, it.handler.is_some());
                if let Some(finalizer) = &it.finalizer {
                    self.statements(&finalizer.body, taint);
                }
            }
            other => {
                match other {
                    Statement::VariableDeclaration(variables) => self.declare(variables, taint),
                    Statement::ExportDeclaration(export) => {
                        if let Declaration::VariableDeclaration(variables) = &export.declaration {
                            self.declare(variables, taint);
                        }
                    }
                    Statement::ExpressionStatement(it) => self.assign(&it.expression, taint),
                    _ => {}
                }
                self.inspect(taint).visit_statement(other);
            }
        }
    }

    fn for_each<'a>(
        &mut self,
        left: &ForStatementLeft<'a>,
        right: &Expression<'a>,
        body: &Statement<'a>,
        taint: &mut Taint<'a>,
    ) {
        self.inspect(taint).visit_expression(right);
        let origin = taint.origin(right, &self.source);
        let mut inner = taint.clone();
        match left {
            ForStatementLeft::VariableDeclaration(variables) => {
                variables.declarations.iter().for_each(|d| inner.set(&d.id, origin.as_ref()));
            }
            ForStatementLeft::AssignmentTargetIdentifier(name) => {
                inner.set_name(name.name.as_str(), origin.as_ref());
            }
            _ => {}
        }
        self.body(body, &mut inner);
        taint.merge(&[inner], false);
    }

    fn repeat<'a>(&mut self, test: &Expression<'a>, body: &Statement<'a>, taint: &mut Taint<'a>) {
        self.inspect(taint).visit_expression(test);
        let mut inner = taint.clone();
        self.body(body, &mut inner);
        taint.merge(&[inner], false);
    }

    fn declare<'a>(&self, variables: &VariableDeclaration<'a>, taint: &mut Taint<'a>) {
        for variable in &variables.declarations {
            let origin = variable.init.as_ref().and_then(|init| taint.origin(init, &self.source));
            taint.set(&variable.id, origin.as_ref());
        }
    }

    /// `name = value`. Other assignments change nothing.
    fn assign<'a>(&self, expression: &Expression<'a>, taint: &mut Taint<'a>) {
        if let Expression::AssignmentExpression(it) = expression
            && it.operator.is_assign()
            && let AssignmentTarget::AssignmentTargetIdentifier(name) = &it.left
        {
            let origin = taint.origin(&it.right, &self.source);
            taint.set_name(name.name.as_str(), origin.as_ref());
        }
    }

    fn inspect<'i, 'a>(&'i mut self, taint: &'i Taint<'a>) -> Inspect<'i, 'a, Self> {
        Inspect { scan: self, taint }
    }

    fn report(&mut self, rule: &Rule, sink: Span, origin: &Origin) {
        let line = self.source.line(sink);
        let text = utf16_prefix(self.source.text(sink), 180);
        let evidence = |kind, line: usize, snippet, detail| Evidence {
            kind,
            tool: self.scanner.to_owned(),
            detail,
            provenance: Some(Provenance::Scanner),
            file: Some(self.path.to_owned()),
            line: Some(line as i64),
            snippet,
            layout: EvidenceLayout::Traced,
            extra: Extra::new(),
        };
        let flow = "Compiler-AST intraprocedural taint propagation reaches the sink.".to_owned();
        self.findings.push(Finding {
            id: finding_id(&[rule.id, self.path, &line.to_string(), &text]),
            title: rule.title.to_owned(),
            category: rule.category.to_owned(),
            cwe: Some(rule.cwe.to_owned()),
            severity: rule.severity,
            confidence: 0.86,
            status: FindingStatus::Candidate,
            description: rule.description.to_owned(),
            attack_scenario: rule.attack_scenario.to_owned(),
            remediation: rule.remediation.to_owned(),
            source: self.scanner.to_owned(),
            evidence: vec![
                evidence(
                    EvidenceKind::Source,
                    origin.line,
                    Some(origin.snippet.clone()),
                    origin.detail.clone(),
                ),
                evidence(EvidenceKind::DataFlow, line, None, flow),
                evidence(
                    EvidenceKind::Sink,
                    line,
                    Some(self.source.snippet(line)),
                    format!("Dangerous sink: {text}"),
                ),
            ],
            validation: vec![],
            novelty: NoveltyRecord::default(),
            tags: ["static-analysis", "compiler-ast", "intraprocedural-taint"].map(str::to_owned).to_vec(),
            related_findings: None,
            extra: Extra::new(),
        });
    }
}

/// Searches a piece of the program for sinks, with the taint as it is at that point.
struct Inspect<'i, 'a, S> {
    scan: &'i mut S,
    taint: &'i Taint<'a>,
}

impl<'a> Inspect<'_, 'a, Scan<'_>> {
    fn function(&mut self, parameters: &FormalParameters<'a>, body: FunctionCode<'_, 'a>) {
        let mut taint = self.taint.clone();
        parameters.items.iter().for_each(|p| taint.set(&p.pattern, None));
        parameters.rest.iter().for_each(|p| taint.set(&p.rest.argument, None));
        match body {
            FunctionCode::Block(body) => self.scan.statements(&body.statements, &mut taint),
            FunctionCode::Expression(body) => self.scan.inspect(&taint).visit_expression(body),
        }
    }

    fn call(&mut self, span: Span, callee: &Expression<'a>, arguments: &[Argument<'a>]) {
        let sink = match callee {
            Expression::Identifier(name) => rules::function_sink(name.name.as_str()),
            _ => called_member(callee)
                .and_then(|m| rules::method_sink(receiver_name(&m.object)?, m.property.name.as_str())),
        };
        let Some((rule, kinds)) = sink else { return };
        for kind in kinds {
            let dangerous = match kind {
                Arguments::All => arguments,
                Arguments::First => &arguments[..arguments.len().min(1)],
                Arguments::AllInShell if arguments.iter().any(is_shell_option) => arguments,
                Arguments::AllInShell => continue,
            };
            let origin = dangerous
                .iter()
                .filter_map(|a| self.taint.argument_origin(a, &self.scan.source))
                .find(|o| o.is_dangerous_for(rule));
            if let Some(origin) = origin {
                self.scan.report(rule, span, &origin);
            }
        }
    }
}

enum FunctionCode<'e, 'a> {
    Block(&'e FunctionBody<'a>),
    Expression(&'e Expression<'a>),
}

/// `{ shell: true }`
fn is_shell_option(argument: &Argument) -> bool {
    let Argument::ObjectExpression(options) = argument else { return false };
    options.properties.iter().any(|property| {
        matches!(property, ObjectPropertyKind::ObjectProperty(option)
            if matches!(&option.key, PropertyKey::StaticIdentifier(name) if name.name == "shell")
                && matches!(&option.value, Expression::BooleanLiteral(value) if value.value))
    })
}

impl<'a> Visit<'a> for Inspect<'_, 'a, Scan<'_>> {
    // Only the body of a function is searched, not its parameters' default values.
    fn visit_function(&mut self, it: &Function<'a>, flags: ScopeFlags) {
        match &it.body {
            Some(body) => self.function(&it.params, FunctionCode::Block(body)),
            None => walk::walk_function(self, it, flags),
        }
    }

    fn visit_arrow_function_expression(&mut self, it: &ArrowFunctionExpression<'a>) {
        match &it.body {
            ArrowFunctionBody::FunctionBody(body) => self.function(&it.params, FunctionCode::Block(body)),
            body => self.function(&it.params, FunctionCode::Expression(body.to_expression())),
        }
    }

    fn visit_method_definition(&mut self, it: &MethodDefinition<'a>) {
        match &it.value.body {
            Some(body) => self.function(&it.value.params, FunctionCode::Block(body)),
            None => walk::walk_method_definition(self, it),
        }
    }

    fn visit_object_method_property(&mut self, it: &ObjectMethodProperty<'a>) {
        self.visit_function(&it.value, ScopeFlags::Function);
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        self.call(it.span, &it.callee, &it.arguments);
        walk::walk_call_expression(self, it);
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        self.call(it.span, &it.callee, &it.arguments);
        walk::walk_new_expression(self, it);
    }

    fn visit_jsx_attribute(&mut self, it: &JSXAttribute<'a>) {
        if let JSXAttributeName::Identifier(name) = &it.name
            && name.name == "dangerouslySetInnerHTML"
            && let Some(JSXAttributeValue::ExpressionContainer(value)) = &it.value
            && let Some(expression) = value.expression.as_expression()
            && let Some(origin) = self.taint.origin(expression, &self.scan.source)
            && origin.is_dangerous_for(&rules::HTML)
        {
            self.scan.report(&rules::HTML, it.span, &origin);
        }
        walk::walk_jsx_attribute(self, it);
    }
}
