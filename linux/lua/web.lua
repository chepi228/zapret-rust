-- Route outgoing web requests to the Rust TCP splitter.
function web(ctx, desync)
    if desync.outgoing and (desync.l7payload == "tls_client_hello" or desync.l7payload == "http_req") then
        return multisplit(ctx, desync)
    end
    return VERDICT_PASS
end
