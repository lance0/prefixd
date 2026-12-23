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
    let (mut rows, inherited) = customers(data, "lab").unwrap();
    assert_eq!(inherited, Inherited::default());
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
    d.prefixes[0]["tenant"] = Value::Null;
    reject(d, "assign a tagged tenant");
    let mut d = example();
    d.addresses[0].as_object_mut().unwrap().remove("tenant");
    reject(d, "restore tenant");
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
    let owner = json!({"id":2});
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
#[test]
fn only_covered_null_tenants_inherit_and_each_object_counts_once() {
    let mut d = example();
    d.addresses[0]["tenant"] = Value::Null;
    let mut child = d.prefixes[0].clone();
    child["id"] = json!(12);
    child["prefix"] = json!("192.0.2.0/25");
    child["tenant"] = Value::Null;
    child["tags"] = json!([]);
    d.prefixes.push(child);
    for (id, ip) in [(21, "192.0.2.1/24"), (22, "198.51.100.1/24")] {
        d.addresses.push(json!({"id":id,"address":ip,"tenant":null,"vrf":null,"status":{"value":"active"},"tags":[]}));
    }
    d.ranges.push(json!({"id":40,"start_address":"192.0.1.255/24","end_address":"192.0.2.2/24","tenant":null,"vrf":null,"status":{"value":"active"},"tags":[]}));
    let (rows, counts) = customers(d, "lab").unwrap();
    assert_eq!(
        counts,
        Inherited {
            addresses: 2,
            prefixes: 1,
            ranges: 1
        }
    );
    assert_eq!(rows[0].customer_id, "nb-lab-t1");
    assert_eq!(rows[0].services[0].assets[0].ip, "192.0.2.53");
    let mut d = example();
    d.addresses[0]["tenant"] = json!({"id":2});
    reject(d, "ID 20");
}

#[test]
fn reports_total_and_first_twenty_independent_refusals() {
    let mut d = example();
    d.prefixes=(1..=50).map(|id|json!({"id":id,"prefix":"192.0.2.0/24","tenant":null,"vrf":null,"status":{"value":"active"},"tags":[{"slug":"prefixd-protect"}]})).collect();
    let error = customers(d, "lab").unwrap_err();
    assert_eq!(error.lines().next(), Some("NetBox mapping refusals: 50"));
    assert_eq!(error.lines().count(), 21);
    for id in 1..=20 {
        assert!(error.contains(&format!("(ID {id})")));
    }
    let mut d = example();
    d.services[0]["port_mappings"] = json!([]);
    let mut second = d.services[0].clone();
    second["id"] = json!(31);
    d.services.push(second);
    let error = customers(d, "lab").unwrap_err();
    assert!(error.contains("ID 30") && error.contains("ID 31"));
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
