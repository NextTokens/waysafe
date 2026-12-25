//! Which value an expression gets its attacker-controlled data from.

use std::collections::HashMap;
use std::rc::Rc;

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use waysafe_core::util::text::utf16_prefix;

use crate::rules;
use crate::source::Source;

#[derive(Clone)]
pub struct Origin {
    pub line: usize,
    pub detail: String,
    pub snippet: String,
    /// It went through something that makes it safe to show as HTML.
    pub safe_as_html: bool,
}

impl Origin {
    pub fn is_dangerous_for(&self, rule: &rules::Rule) -> bool {
        !(self.safe_as_html && rule.id == rules::HTML.id)
    }
}

/// The variables that hold attacker-controlled data at some point in the program.
#[derive(Clone, Default)]
pub struct Taint<'a>(HashMap<&'a str, Rc<Origin>>);

impl<'a> Taint<'a> {
    pub fn set(&mut self, pattern: &BindingPattern<'a>, origin: Option<&Rc<Origin>>) {
        for_each_name(pattern, &mut |name| self.set_name(name, origin));
    }

    pub fn set_name(&mut self, name: &'a str, origin: Option<&Rc<Origin>>) {
        match origin {
            Some(origin) => self.0.insert(name, origin.clone()),
            None => self.0.remove(name),
        };
    }

    /// Joins the branches of a split. What is tainted in one branch is tainted after it.
    /// It is clean again only if one of the branches always runs and all of them clean it.
    pub fn merge(&mut self, branches: &[Self], one_always_runs: bool) {
        if one_always_runs && !branches.is_empty() {
            self.0.retain(|name, _| branches.iter().any(|b| b.0.contains_key(name)));
        }
        for (name, origin) in branches.iter().flat_map(|b| &b.0) {
            self.0.entry(name).or_insert_with(|| origin.clone());
        }
    }

    /// The first attacker-controlled value inside an expression.
    pub fn origin(&self, expression: &Expression<'a>, source: &Source) -> Option<Rc<Origin>> {
        let mut search = Search { taint: self, source, found: None };
        search.visit_expression(expression);
        search.found
    }

    pub fn argument_origin(&self, argument: &Argument<'a>, source: &Source) -> Option<Rc<Origin>> {
        let mut search = Search { taint: self, source, found: None };
        search.visit_argument(argument);
        search.found
    }
}

fn for_each_name<'a>(pattern: &BindingPattern<'a>, use_name: &mut impl FnMut(&'a str)) {
    match pattern {
        BindingPattern::BindingIdentifier(name) => use_name(name.name.as_str()),
        BindingPattern::AssignmentPattern(default) => for_each_name(&default.left, use_name),
        BindingPattern::ObjectPattern(object) => {
            object.properties.iter().for_each(|p| for_each_name(&p.value, use_name));
            object.rest.iter().for_each(|r| for_each_name(&r.argument, use_name));
        }
        BindingPattern::ArrayPattern(array) => {
            array
                .elements
                .iter()
                .filter_map(|e| e.as_binding_pattern())
                .for_each(|e| for_each_name(e, use_name));
            array.rest.iter().for_each(|r| for_each_name(&r.argument, use_name));
        }
    }
}

/// The parts of `a.b.c`. An index is left out: `a['x'].b` is `a.b`. What comes before a
/// call or a literal is not known: `f().b` is `b`, and `f()` has no name.
fn name_parts<'e>(expression: &'e Expression, last: Option<&'e str>) -> Vec<&'e str> {
    let mut parts = Vec::from_iter(last);
    let mut next = Some(expression);
    while let Some(expression) = next {
        let member = match expression.get_inner_expression() {
            Expression::Identifier(name) => {
                parts.push(name.name.as_str());
                None
            }
            Expression::ChainExpression(chain) => match &chain.expression {
                ChainElement::TSNonNullExpression(inner) => {
                    next = Some(&inner.expression);
                    continue;
                }
                element => element.as_member_expression(),
            },
            other => other.as_member_expression(),
        };
        next = member.map(|member| {
            match member {
                MemberExpression::StaticMemberExpression(it) => parts.push(it.property.name.as_str()),
                // No source or receiver has a private name.
                MemberExpression::PrivateFieldExpression(_) => parts.push("#"),
                MemberExpression::ComputedMemberExpression(_) => {}
            }
            member.object()
        });
    }
    parts.reverse();
    parts
}

/// The last part of the name of the object that a method is called on.
pub fn receiver_name<'e>(object: &'e Expression) -> Option<&'e str> {
    name_parts(object, None).pop()
}

struct Search<'s, 'a> {
    taint: &'s Taint<'a>,
    source: &'s Source<'s>,
    found: Option<Rc<Origin>>,
}

impl<'a> Search<'_, 'a> {
    fn look_up(&mut self, name: &str) {
        if self.found.is_none() {
            self.found = self.taint.0.get(name).cloned();
        }
    }

    /// `true` if nothing inside this node is left to look at.
    fn is_source(&mut self, is_source: impl FnOnce() -> bool, span: Span) -> bool {
        if self.found.is_none() && is_source() {
            let line = self.source.line(span);
            let text = utf16_prefix(self.source.text(span), 160);
            self.found = Some(Rc::new(Origin {
                line,
                detail: format!("Attacker-controlled input expression: {text}"),
                snippet: self.source.snippet(line),
                safe_as_html: false,
            }));
        }
        self.found.is_some()
    }

    fn is_source_chain(&mut self, expression: &Expression, span: Span) -> bool {
        self.is_source(|| rules::is_source_chain(&name_parts(expression, None)), span)
    }

    /// `true` if the call makes its arguments safe, so that they are dealt with.
    fn is_sanitizer(&mut self, callee: &Expression, arguments: &[Argument<'a>]) -> bool {
        let name = match callee {
            Expression::Identifier(name) => name.name.as_str(),
            _ => match called_member(callee) {
                Some(member) => member.property.name.as_str(),
                None => return false,
            },
        };
        if rules::MARKUP_SANITIZERS.contains(&name) {
            let origin = arguments.iter().find_map(|a| self.taint.argument_origin(a, self.source));
            self.found = origin.map(|o| Rc::new(Origin { safe_as_html: true, ..(*o).clone() }));
            return true;
        }
        rules::NUMERIC_SANITIZERS.contains(&name)
    }
}

/// `x.name` in `x.name(…)`.
pub fn called_member<'e, 'a>(callee: &'e Expression<'a>) -> Option<&'e StaticMemberExpression<'a>> {
    match callee {
        Expression::StaticMemberExpression(member) => Some(member),
        _ => None,
    }
}

impl<'a> Visit<'a> for Search<'_, 'a> {
    fn visit_expression(&mut self, it: &Expression<'a>) {
        if self.found.is_none() {
            walk::walk_expression(self, it);
        }
    }

    fn visit_statement(&mut self, it: &Statement<'a>) {
        if self.found.is_none() {
            walk::walk_statement(self, it);
        }
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        if self.found.is_some() || self.is_sanitizer(&it.callee, &it.arguments) {
            return;
        }
        let is_source = || rules::is_source_call(&name_parts(&it.callee, None));
        if !self.is_source(is_source, it.span) {
            walk::walk_call_expression(self, it);
        }
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        if self.found.is_none() && !self.is_sanitizer(&it.callee, &it.arguments) {
            walk::walk_new_expression(self, it);
        }
    }

    fn visit_static_member_expression(&mut self, it: &StaticMemberExpression<'a>) {
        if !self
            .is_source(|| rules::is_source_chain(&name_parts(&it.object, Some(&it.property.name))), it.span)
        {
            walk::walk_static_member_expression(self, it);
        }
    }

    fn visit_private_field_expression(&mut self, it: &PrivateFieldExpression<'a>) {
        if !self.is_source(|| rules::is_source_chain(&name_parts(&it.object, Some("#"))), it.span) {
            walk::walk_private_field_expression(self, it);
        }
    }

    fn visit_computed_member_expression(&mut self, it: &ComputedMemberExpression<'a>) {
        if !self.is_source_chain(&it.object, it.span) {
            walk::walk_computed_member_expression(self, it);
        }
    }

    fn visit_parenthesized_expression(&mut self, it: &ParenthesizedExpression<'a>) {
        if !self.is_source_chain(&it.expression, it.span) {
            walk::walk_parenthesized_expression(self, it);
        }
    }

    fn visit_ts_as_expression(&mut self, it: &TSAsExpression<'a>) {
        if !self.is_source_chain(&it.expression, it.span) {
            walk::walk_ts_as_expression(self, it);
        }
    }

    fn visit_ts_satisfies_expression(&mut self, it: &TSSatisfiesExpression<'a>) {
        if !self.is_source_chain(&it.expression, it.span) {
            walk::walk_ts_satisfies_expression(self, it);
        }
    }

    fn visit_ts_type_assertion(&mut self, it: &TSTypeAssertion<'a>) {
        if !self.is_source_chain(&it.expression, it.span) {
            walk::walk_ts_type_assertion(self, it);
        }
    }

    fn visit_ts_non_null_expression(&mut self, it: &TSNonNullExpression<'a>) {
        if !self.is_source_chain(&it.expression, it.span) {
            walk::walk_ts_non_null_expression(self, it);
        }
    }

    // Any name counts, also of a property or a type: with a tainted
    // `id`, both `f(id)` and `user.id` are tainted.
    fn visit_identifier_reference(&mut self, it: &IdentifierReference<'a>) {
        self.look_up(&it.name);
    }
    fn visit_identifier_name(&mut self, it: &IdentifierName<'a>) {
        self.look_up(&it.name);
    }
    fn visit_binding_identifier(&mut self, it: &BindingIdentifier<'a>) {
        self.look_up(&it.name);
    }
    fn visit_label_identifier(&mut self, it: &LabelIdentifier<'a>) {
        self.look_up(&it.name);
    }
    fn visit_jsx_identifier(&mut self, it: &JSXIdentifier<'a>) {
        self.look_up(&it.name);
    }
    fn visit_import_meta(&mut self, _: &ImportMeta) {
        self.look_up("meta");
    }
    fn visit_new_target(&mut self, _: &NewTarget) {
        self.look_up("target");
    }
}
