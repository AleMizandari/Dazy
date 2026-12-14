//! Functions callable from expressions, named as in Cloudflare's rule language.

use wirefilter::{
    CompoundType, FunctionArgs, LhsValue, SchemeBuilder, SimpleFunctionArgKind, SimpleFunctionDefinition,
    SimpleFunctionImpl, SimpleFunctionParam, Type,
};

fn bytes_arg<'a>(args: FunctionArgs<'_, 'a>) -> Option<wirefilter::Bytes<'a>> {
    match args.next()?.ok()? {
        LhsValue::Bytes(b) => Some(b),
        _ => None,
    }
}

fn lower<'a>(args: FunctionArgs<'_, 'a>) -> Option<LhsValue<'a>> {
    let mut b = bytes_arg(args)?;
    if b.iter().any(u8::is_ascii_uppercase) {
        b.to_mut().make_ascii_lowercase();
    }
    Some(LhsValue::Bytes(b))
}

fn upper<'a>(args: FunctionArgs<'_, 'a>) -> Option<LhsValue<'a>> {
    let mut b = bytes_arg(args)?;
    if b.iter().any(u8::is_ascii_lowercase) {
        b.to_mut().make_ascii_uppercase();
    }
    Some(LhsValue::Bytes(b))
}

fn len<'a>(args: FunctionArgs<'_, 'a>) -> Option<LhsValue<'a>> {
    Some(LhsValue::Int(bytes_arg(args)?.len() as i64))
}

fn starts_with<'a>(args: FunctionArgs<'_, 'a>) -> Option<LhsValue<'a>> {
    let (value, prefix) = (bytes_arg(args)?, bytes_arg(args)?);
    Some(LhsValue::Bool(value.starts_with(&prefix)))
}

fn ends_with<'a>(args: FunctionArgs<'_, 'a>) -> Option<LhsValue<'a>> {
    let (value, suffix) = (bytes_arg(args)?, bytes_arg(args)?);
    Some(LhsValue::Bool(value.ends_with(&suffix)))
}

fn bools<'a>(args: FunctionArgs<'_, 'a>) -> Option<Vec<bool>> {
    match args.next()?.ok()? {
        LhsValue::Array(arr) => Some(arr.iter().map(|v| matches!(v, LhsValue::Bool(true))).collect()),
        _ => None,
    }
}

fn any<'a>(args: FunctionArgs<'_, 'a>) -> Option<LhsValue<'a>> {
    Some(LhsValue::Bool(bools(args)?.contains(&true)))
}

fn all<'a>(args: FunctionArgs<'_, 'a>) -> Option<LhsValue<'a>> {
    Some(LhsValue::Bool(!bools(args)?.contains(&false)))
}

/// Each function: its name, how it is called, and what it gives.
pub const FUNCTIONS: [(&str, &str, &str); 7] = [
    ("lower", "lower(field)", "The text in lower case."),
    ("upper", "upper(field)", "The text in upper case."),
    ("len", "len(field)", "The text's length in bytes."),
    ("starts_with", "starts_with(field, \"text\")", "Whether the text begins with the given one."),
    ("ends_with", "ends_with(field, \"text\")", "Whether the text ends with the given one."),
    ("any", "any(field[*] ...)", "Whether any of a list's checks holds, e.g. any(sensor.findings[*] eq \"webdriver\")."),
    ("all", "all(field[*] ...)", "Whether every one of a list's checks holds."),
];

/// Each operator: its words and signs, the kinds of value it compares, and what it does.
pub const OPERATORS: [(&[&str], &[&str], &str); 13] = [
    (&["eq", "=="], &["text", "number", "ip", "boolean"], "Equal."),
    (&["ne", "!="], &["text", "number", "ip", "boolean"], "Not equal."),
    (&["lt", "<"], &["text", "number", "ip"], "Less than."),
    (&["le", "<="], &["text", "number", "ip"], "Less than or equal."),
    (&["gt", ">"], &["text", "number", "ip"], "Greater than."),
    (&["ge", ">="], &["text", "number", "ip"], "Greater than or equal."),
    (&["contains"], &["text"], "The text holds the given one."),
    (&["matches", "~"], &["text"], "The text matches a regular expression."),
    (&["wildcard"], &["text"], "The text matches a pattern where * is any run of characters, in any case."),
    (&["strict wildcard"], &["text"], "As wildcard, with case."),
    (&["in"], &["text", "number", "ip"], "One of a set: {\"a\" \"b\"}, {1..5}, {192.0.2.0/24 198.51.100.7}."),
    (&["&", "bitwise_and"], &["number"], "Some bit is set in both."),
    (&["not", "!", "and", "&&", "or", "||", "xor", "^^"], &["boolean"], "Join and negate checks; parentheses group them."),
];

pub(crate) fn register(builder: &mut SchemeBuilder) {
    let field = |val_type| SimpleFunctionParam {
        arg_kind: SimpleFunctionArgKind::Field,
        val_type,
    };
    let literal = |val_type| SimpleFunctionParam {
        arg_kind: SimpleFunctionArgKind::Literal,
        val_type,
    };
    let bool_array = || Type::Array(CompoundType::from(Type::Bool));
    type Impl = for<'i, 'a> fn(FunctionArgs<'i, 'a>) -> Option<LhsValue<'a>>;

    let definitions: [(Vec<SimpleFunctionParam>, Type, Impl); FUNCTIONS.len()] = [
        (vec![field(Type::Bytes)], Type::Bytes, lower),
        (vec![field(Type::Bytes)], Type::Bytes, upper),
        (vec![field(Type::Bytes)], Type::Int, len),
        (vec![field(Type::Bytes), literal(Type::Bytes)], Type::Bool, starts_with),
        (vec![field(Type::Bytes), literal(Type::Bytes)], Type::Bool, ends_with),
        (vec![field(bool_array())], Type::Bool, any),
        (vec![field(bool_array())], Type::Bool, all),
    ];
    for ((name, _, _), (params, return_type, implementation)) in FUNCTIONS.into_iter().zip(definitions) {
        let definition = SimpleFunctionDefinition {
            params: params.into(),
            opt_params: Box::new([]),
            return_type,
            implementation: SimpleFunctionImpl::new(implementation),
        };
        builder.add_function(name, definition).expect("unique function name");
    }
}
