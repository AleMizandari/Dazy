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

    let definitions: [(&str, Vec<SimpleFunctionParam>, Type, Impl); 7] = [
        ("lower", vec![field(Type::Bytes)], Type::Bytes, lower),
        ("upper", vec![field(Type::Bytes)], Type::Bytes, upper),
        ("len", vec![field(Type::Bytes)], Type::Int, len),
        ("starts_with", vec![field(Type::Bytes), literal(Type::Bytes)], Type::Bool, starts_with),
        ("ends_with", vec![field(Type::Bytes), literal(Type::Bytes)], Type::Bool, ends_with),
        ("any", vec![field(bool_array())], Type::Bool, any),
        ("all", vec![field(bool_array())], Type::Bool, all),
    ];
    for (name, params, return_type, implementation) in definitions {
        let definition = SimpleFunctionDefinition {
            params: params.into(),
            opt_params: Box::new([]),
            return_type,
            implementation: SimpleFunctionImpl::new(implementation),
        };
        builder.add_function(name, definition).expect("unique function name");
    }
}
