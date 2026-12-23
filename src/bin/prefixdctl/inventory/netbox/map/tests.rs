use super::*;
use serde_json::json;

fn example() -> Snapshot {
    let tags = json!([{"slug":"prefixd-protect"}]);
    let mut data = Snapshot {
        tenants: vec![json!({"id":1,"name":"Example","tags":tags})],
        prefixes: vec![
            json!({"id":10,"prefix":"192.0.2.0/24","tenant":{"id":1},"vrf":null,"status":{"value":"active"},"tags":tags}),
        ],
        addresses: vec![
            json!({"id":20,"address":"192.0.2.53/24","tenant":{"id":1},"vrf":null,"status":{"value":"active"},"tags":tags}),
        ],
        services: vec![
            json!({"id":30,"name":"DNS","ipaddresses":[{"id":20}],"port_mappings":["udp/53","tcp/53","tcp/53"],"tags":tags}),
        ],
        ranges: vec![],
    };
    let mut v6 = data.prefixes[0].clone();
    v6["id"] = json!(11);
    v6["prefix"] = json!("2001:db8::/48");
    data.prefixes.push(v6);
    data
}
fn reject(data: Snapshot, expected: &str) {
    let err = customers(data, "lab").unwrap_err();
    assert!(err.contains(expected) && err.contains("ID"), "{err}");
}
#[test]
fn adr_example_and_standalone_child() {
    let mut data = example();
    let mut parent = data.prefixes[0].clone();
    parent["id"] = json!(12);
    parent["tags"] = json!([{"slug":"prefixd-protect-extra"}]);
    parent["prefix"] = json!("192.0.0.0/16");
    parent["tenant"] = Value::Null;
    data.prefixes.push(parent);
    let mut rows = customers(data, "lab").unwrap();
    super::super::normalize(&mut rows).unwrap();
    assert_eq!(
        serde_json::to_value(rows).unwrap(),
        json!([{"customer_id":"nb-lab-t1","name":"Example","prefixes":["192.0.2.0/24","2001:db8::/48"],"services":[{"service_id":"nb-lab-s30","name":"DNS","assets":[{"ip":"192.0.2.53","role":null,"interface":null}],"allowed_ports":{"tcp":[53],"udp":[53]}}]}])
    );
}
#[test]
fn require_selected_global_active_ownership_and_valid_schema() {
    for (field, value) in [
        ("vrf", json!({"id":2})),
        ("tenant", Value::Null),
        ("status", json!({"value":"reserved"})),
        ("tags", json!([{}])),
        ("status", Value::Null),
    ] {
        let mut d = example();
        d.prefixes[0][field] = value.clone();
        reject(d, "ID 10");
        let mut d = example();
        d.addresses[0][field] = value;
        reject(d, "ID 20");
    }
    let mut d = example();
    d.tenants[0]["tags"] = json!([]);
    reject(d, "tag tenant");
    for bad in ["192.0.2.1/24", "192.0.2.0/33", "::ffff:192.0.2.0/120"] {
        let mut d = example();
        d.prefixes[0]["prefix"] = json!(bad);
        reject(d, "ID 10");
    }
    for net in ["192.0.2.0/24", "192.0.2.128/25"] {
        let mut d = example();
        d.prefixes[1]["prefix"] = json!(net);
        reject(d, "intersect");
    }
}
#[test]
fn untagged_children_addresses_and_crossing_ranges_must_agree() {
    for owner in [Value::Null, json!({"id":2})] {
        let mut d = example();
        d.prefixes[1]["prefix"] = json!("192.0.2.0/25");
        d.prefixes[1]["tags"] = json!([]);
        d.prefixes[1]["tenant"] = owner.clone();
        reject(d, "ID 11");
        let mut d = example();
        let mut ip = d.addresses[0].clone();
        ip["id"] = json!(21);
        ip["tenant"] = owner.clone();
        ip["tags"] = json!([]);
        d.addresses.push(ip);
        reject(d, "ID 21");
        let mut d = example();
        d.ranges.push(json!({"id":40,"start_address":"192.0.1.255/24","end_address":"192.0.2.0/24","tags":[],"vrf":null,"tenant":owner,"status":{"value":"active"}}));
        reject(d, "ID 40");
    }
}
#[test]
fn service_requires_valid_ports_and_explicit_unique_bindings() {
    for ports in [
        json!([]),
        json!(["tcp/0"]),
        json!(["udp/65536"]),
        json!(["sctp/53"]),
        json!(["tcp"]),
    ] {
        let mut d = example();
        d.services[0]["port_mappings"] = ports;
        reject(d, "DNS");
    }
    for refs in [json!([]), json!([{"id":99}]), json!([{"id":20},{"id":20}])] {
        let mut d = example();
        d.services[0]["ipaddresses"] = refs;
        reject(d, "DNS");
    }
    let mut d = example();
    d.addresses[0]["tags"] = json!([]);
    reject(d, "DNS");
    let mut d = example();
    d.services.clear();
    reject(d, "bind to");
    let mut d = example();
    d.addresses[0]["address"] = json!("198.51.100.1/24");
    reject(d, "covering");
    for same in [true, false] {
        let mut d = example();
        let mut ip = d.addresses[0].clone();
        ip["id"] = json!(21);
        if !same {
            d.tenants
                .push(json!({"id":2,"name":"Other","tags":[{"slug":"prefixd-protect"}]}));
            d.prefixes[1]["tenant"] = json!({"id":2});
            ip["tenant"] = json!({"id":2});
            ip["address"] = json!("2001:db8::1/48");
        }
        d.addresses.push(ip);
        d.services[0]["ipaddresses"] = json!([{"id":20},{"id":21}]);
        reject(d, if same { "duplicate" } else { "split" });
    }
}
