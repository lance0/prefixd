use anyhow::Result;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::str::FromStr;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Inventory {
    pub customers: Vec<Customer>,
    #[serde(skip)]
    ip_index_v4: HashMap<Ipv4Addr, (String, Option<String>, Option<String>)>,
    #[serde(skip)]
    ip_index_v6: HashMap<Ipv6Addr, (String, Option<String>, Option<String>)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Customer {
    pub customer_id: String,
    pub name: String,
    pub prefixes: Vec<String>,
    #[serde(default)]
    pub services: Vec<Service>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Service {
    pub service_id: String,
    pub name: String,
    #[serde(default)]
    pub assets: Vec<Asset>,
    #[serde(default)]
    pub allowed_ports: AllowedPorts,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Asset {
    pub ip: String,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub interface: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AllowedPorts {
    #[serde(default)]
    pub udp: Vec<u16>,
    #[serde(default)]
    pub tcp: Vec<u16>,
}

#[derive(Debug, Clone)]
pub struct IpContext {
    pub customer_id: String,
    pub customer_name: String,
    pub service_id: Option<String>,
    pub service_name: Option<String>,
    pub interface: Option<String>,
    pub allowed_ports: AllowedPorts,
}

impl Inventory {
    pub fn new(customers: Vec<Customer>) -> Self {
        let mut inv = Self {
            customers,
            ip_index_v4: HashMap::new(),
            ip_index_v6: HashMap::new(),
        };
        inv.build_index();
        inv
    }

    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let (inventory, mut keys) = Self::load_with_unknown_keys(path)?;
        if let Some(warning) = inventory.profile_warning(&mut keys) {
            tracing::warn!("{warning}");
        }
        Ok(inventory)
    }

    /// [`Inventory::load`], also returning the keys the document contains but
    /// this release ignores. Startup warns about each of them.
    pub fn load_with_unknown_keys<P: AsRef<Path>>(path: P) -> Result<(Self, Vec<String>)> {
        Self::from_yaml(&std::fs::read_to_string(path)?)
    }

    /// Parse an `inventory.yaml` document and collect its unknown keys.
    /// Validation stays inside this entry point so startup, reload and
    /// `--check` all reject the same documents.
    pub fn from_yaml(content: &str) -> Result<(Self, Vec<String>)> {
        let (mut inventory, unknown_keys) = crate::config::parse_secret_yaml::<Inventory>(content)?;
        inventory.validate()?;
        inventory.validate_unique_owners()?;
        inventory.build_index();
        Ok((inventory, unknown_keys))
    }

    /// Replace per-customer unknown-key notices with one actionable warning.
    /// Use only the positions reported by serde, never the ignored values.
    pub(crate) fn profile_warning(&self, keys: &mut Vec<String>) -> Option<String> {
        use std::fmt::Write;

        let mut ids = String::new();
        let mut count = 0;
        keys.retain(|key| {
            let Some(index) = key
                .strip_prefix("customers[")
                .and_then(|rest| rest.strip_suffix("].policy_profile"))
                .and_then(|index| index.parse::<usize>().ok())
            else {
                return true;
            };
            if count < 3 {
                if count > 0 {
                    ids.push_str(", ");
                }
                write!(ids, "{:?}", self.customers[index].customer_id).unwrap();
            }
            count += 1;
            false
        });
        if count > 3 {
            write!(ids, " and {} more", count - 3).unwrap();
        }
        (count > 0).then(|| {
            format!(
                "inventory.yaml: policy_profile ignored for customers {ids}; it had no effect. Delete this line from each customer."
            )
        })
    }

    /// Reject prefixes and asset addresses that lookups would otherwise skip.
    /// Whole-prefix ownership needs every customer's networks to judge overlap.
    pub fn validate(&self) -> crate::error::Result<()> {
        let nul = |path: String| {
            crate::error::PrefixdError::Config(format!("{path} must not contain a NUL character"))
        };
        for (ci, customer) in self.customers.iter().enumerate() {
            if customer.customer_id.contains('\0') {
                return Err(nul(format!("inventory customer[{ci}].customer_id")));
            }
            for prefix in &customer.prefixes {
                parse_prefix(&customer.customer_id, prefix)?;
            }
            for (si, service) in customer.services.iter().enumerate() {
                if service.service_id.contains('\0') {
                    return Err(nul(format!(
                        "inventory customer[{ci}] service[{si}].service_id"
                    )));
                }
                if service.name.contains('\0') {
                    return Err(nul(format!("inventory customer[{ci}] service[{si}].name")));
                }
                for (ai, asset) in service.assets.iter().enumerate() {
                    if asset
                        .interface
                        .as_deref()
                        .is_some_and(|value| value.contains('\0'))
                    {
                        return Err(nul(format!(
                            "inventory customer[{ci}] service[{si}] asset[{ai}].interface"
                        )));
                    }
                    parse_asset(&customer.customer_id, &asset.ip)?;
                }
            }
        }
        Ok(())
    }

    /// Refuse a network or asset address that two different customers list.
    /// Loaded inventories call this once; per-lookup validation stays cheap.
    fn validate_unique_owners(&self) -> crate::error::Result<()> {
        let mut network_owner: HashMap<IpNet, &str> = HashMap::new();
        let mut asset_owner: HashMap<IpAddr, &str> = HashMap::new();
        for customer in &self.customers {
            for prefix in &customer.prefixes {
                let network = parse_prefix(&customer.customer_id, prefix)?.trunc();
                match network_owner.entry(network) {
                    std::collections::hash_map::Entry::Occupied(entry)
                        if *entry.get() != customer.customer_id =>
                    {
                        return Err(crate::error::PrefixdError::Config(format!(
                            "inventory customer {}: prefix {network} is also listed by customer {}",
                            customer.customer_id,
                            entry.get()
                        )));
                    }
                    std::collections::hash_map::Entry::Occupied(_) => {}
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(customer.customer_id.as_str());
                    }
                }
            }
            for asset in customer.services.iter().flat_map(|service| &service.assets) {
                let address = parse_asset(&customer.customer_id, &asset.ip)?;
                match asset_owner.entry(address) {
                    std::collections::hash_map::Entry::Occupied(entry)
                        if *entry.get() != customer.customer_id =>
                    {
                        return Err(crate::error::PrefixdError::Config(format!(
                            "inventory customer {}: asset {address} is also listed by customer {}",
                            customer.customer_id,
                            entry.get()
                        )));
                    }
                    std::collections::hash_map::Entry::Occupied(_) => {}
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(customer.customer_id.as_str());
                    }
                }
            }
        }
        Ok(())
    }

    fn build_index(&mut self) {
        self.ip_index_v4.clear();
        self.ip_index_v6.clear();
        for customer in &self.customers {
            for service in &customer.services {
                for asset in &service.assets {
                    if let Ok(ip) = Ipv4Addr::from_str(&asset.ip) {
                        self.ip_index_v4.insert(
                            ip,
                            (
                                customer.customer_id.clone(),
                                Some(service.service_id.clone()),
                                asset.interface.clone(),
                            ),
                        );
                    } else if let Ok(ip) = Ipv6Addr::from_str(&asset.ip) {
                        self.ip_index_v6.insert(
                            ip,
                            (
                                customer.customer_id.clone(),
                                Some(service.service_id.clone()),
                                asset.interface.clone(),
                            ),
                        );
                    }
                }
            }
        }
    }

    pub fn lookup_ip(&self, ip_str: &str) -> Option<IpContext> {
        // Try to parse as either IPv4 or IPv6
        let ip: IpAddr = ip_str.parse().ok()?;

        match ip {
            IpAddr::V4(ipv4) => self.lookup_ipv4(ipv4),
            IpAddr::V6(ipv6) => self.lookup_ipv6(ipv6),
        }
    }

    /// Attribute a whole network to one customer, never to its first asset.
    /// One configured prefix must contain it; another customer's overlapping
    /// prefix or enclosed asset makes ownership ambiguous. Service data belongs
    /// to individual assets and is deliberately absent from this context.
    ///
    /// An unparseable entry anywhere is an error, never a lost or ambiguous
    /// owner: callers must not withdraw or admit on a partial view.
    pub fn lookup_prefix(&self, prefix: &IpNet) -> crate::error::Result<Option<IpContext>> {
        self.validate()?;
        let mut owner = None;
        for customer in &self.customers {
            for configured in &customer.prefixes {
                if parse_prefix(&customer.customer_id, configured)?.contains(prefix) {
                    if owner.is_some_and(|id| id != customer.customer_id) {
                        return Ok(None);
                    }
                    owner = Some(customer.customer_id.as_str());
                }
            }
        }
        let Some(owner) = owner else {
            return Ok(None);
        };
        for customer in &self.customers {
            if customer.customer_id == owner {
                continue;
            }
            for configured in &customer.prefixes {
                let configured = parse_prefix(&customer.customer_id, configured)?;
                if prefix.contains(&configured) || configured.contains(prefix) {
                    return Ok(None);
                }
            }
            for asset in customer.services.iter().flat_map(|service| &service.assets) {
                if prefix.contains(&parse_asset(&customer.customer_id, &asset.ip)?) {
                    return Ok(None);
                }
            }
        }
        Ok(self.build_context(owner, None, None))
    }

    fn lookup_ipv4(&self, ip: Ipv4Addr) -> Option<IpContext> {
        // Check direct asset match first
        if let Some((customer_id, service_id, interface)) = self.ip_index_v4.get(&ip) {
            return self.build_context(customer_id, service_id.as_deref(), interface.clone());
        }

        // Fall back to the longest containing prefix across all customers.
        let mut best: Option<(u8, &str)> = None;
        for customer in &self.customers {
            for prefix_str in &customer.prefixes {
                if let Ok(prefix) = Ipv4Net::from_str(prefix_str) {
                    if prefix.contains(&ip) && best.is_none_or(|(len, _)| prefix.prefix_len() > len)
                    {
                        best = Some((prefix.prefix_len(), &customer.customer_id));
                    }
                }
            }
        }
        best.and_then(|(_, customer_id)| self.build_context(customer_id, None, None))
    }

    fn lookup_ipv6(&self, ip: Ipv6Addr) -> Option<IpContext> {
        // Check direct asset match first
        if let Some((customer_id, service_id, interface)) = self.ip_index_v6.get(&ip) {
            return self.build_context(customer_id, service_id.as_deref(), interface.clone());
        }

        // Fall back to the longest containing prefix across all customers.
        let mut best: Option<(u8, &str)> = None;
        for customer in &self.customers {
            for prefix_str in &customer.prefixes {
                if let Ok(prefix) = Ipv6Net::from_str(prefix_str) {
                    if prefix.contains(&ip) && best.is_none_or(|(len, _)| prefix.prefix_len() > len)
                    {
                        best = Some((prefix.prefix_len(), &customer.customer_id));
                    }
                }
            }
        }
        best.and_then(|(_, customer_id)| self.build_context(customer_id, None, None))
    }

    fn build_context(
        &self,
        customer_id: &str,
        service_id: Option<&str>,
        interface: Option<String>,
    ) -> Option<IpContext> {
        let customer = self
            .customers
            .iter()
            .find(|c| c.customer_id == customer_id)?;

        let (svc_id, svc_name, allowed_ports) = if let Some(sid) = service_id {
            let service = customer.services.iter().find(|s| s.service_id == sid);
            if let Some(svc) = service {
                (
                    Some(svc.service_id.clone()),
                    Some(svc.name.clone()),
                    svc.allowed_ports.clone(),
                )
            } else {
                (None, None, AllowedPorts::default())
            }
        } else {
            (None, None, AllowedPorts::default())
        };

        Some(IpContext {
            customer_id: customer.customer_id.clone(),
            customer_name: customer.name.clone(),
            service_id: svc_id,
            service_name: svc_name,
            interface,
            allowed_ports,
        })
    }

    pub fn is_owned(&self, ip_str: &str) -> bool {
        self.lookup_ip(ip_str).is_some()
    }

    /// Whether one customer prefix contains `network`, or it is one owned
    /// address. Unlike [`Self::lookup_prefix`], nested customers are fine.
    pub fn covers(&self, network: &IpNet) -> bool {
        self.customers
            .iter()
            .flat_map(|customer| &customer.prefixes)
            .any(|prefix| {
                prefix
                    .parse::<IpNet>()
                    .is_ok_and(|prefix| prefix.contains(network))
            })
            || (network.prefix_len() == network.max_prefix_len()
                && self.is_owned(&network.addr().to_string()))
    }
}

fn parse_prefix(customer_id: &str, prefix: &str) -> crate::error::Result<IpNet> {
    let network: IpNet = prefix.parse().map_err(|_| {
        crate::error::PrefixdError::Config(format!(
            "inventory customer {customer_id}: invalid prefix {prefix:?}"
        ))
    })?;
    refuse_mapped(customer_id, &network)?;
    Ok(network)
}

fn parse_asset(customer_id: &str, ip: &str) -> crate::error::Result<IpAddr> {
    let address: IpAddr = ip.parse().map_err(|_| {
        crate::error::PrefixdError::Config(format!(
            "inventory customer {customer_id}: invalid asset IP {ip:?}"
        ))
    })?;
    refuse_mapped(customer_id, &address.into())?;
    Ok(address)
}

/// Victims are stored in IPv4 form, so a mapped entry would never own one.
fn refuse_mapped(customer_id: &str, network: &IpNet) -> crate::error::Result<()> {
    crate::domain::refuse_ipv4_mapped(network).map_err(|message| {
        crate::error::PrefixdError::Config(format!("inventory customer {customer_id}: {message}"))
    })
}

#[cfg(test)]
mod unknown_key_tests {
    use super::*;

    fn keys(document: &str) -> Vec<String> {
        Inventory::from_yaml(document)
            .expect("inventory must load")
            .1
    }

    const CUSTOMER: &str = "\
customers:
  - customer_id: acme
    name: ACME
    prefixes: [203.0.113.0/24]
    services:
      - service_id: dns
        name: DNS
        assets:
          - ip: 203.0.113.10
        allowed_ports:
          udp: [53]
          tcp: [53]
";

    #[test]
    fn legacy_profiles_warn_once_and_only_the_obsolete_field_is_dropped() {
        let clean = CUSTOMER.replace(
            "          - ip: 203.0.113.10",
            "          - ip: 203.0.113.10\n            role: primary\n            interface: eth0",
        );
        let legacy = clean.replace(
            "    name: ACME",
            "    name: ACME\n    policy_profile: strict",
        );
        let (inventory, mut keys) = Inventory::from_yaml(&legacy).unwrap();
        let warning = inventory.profile_warning(&mut keys).unwrap();
        assert!(warning.contains("acme"), "{warning}");
        assert!(keys.is_empty());
        let saved = serde_saphyr::to_string(&inventory).unwrap();
        let yaml = |text: &str| crate::config::parse_yaml::<serde_json::Value>(text).unwrap();
        assert_eq!(yaml(&saved), yaml(&clean));
        let (reloaded, mut keys) = Inventory::from_yaml(&saved).unwrap();
        assert!(reloaded.profile_warning(&mut keys).is_none());
        assert!(keys.is_empty());
    }

    #[test]
    fn reports_unknown_top_level_key() {
        assert_eq!(
            keys("customers: []\ncustomerz: typo\n"),
            vec!["customerz".to_string()]
        );
    }

    #[test]
    fn reports_unknown_customer_key_by_position() {
        let document = CUSTOMER.replacen(
            "    prefixes: [203.0.113.0/24]\n",
            "    prefixes: [203.0.113.0/24]\n    prefixez: typo\n",
            1,
        );
        assert_eq!(keys(&document), vec!["customers[0].prefixez".to_string()]);
    }

    #[test]
    fn reports_unknown_service_key_by_position() {
        let document = CUSTOMER.replacen(
            "        name: DNS\n",
            "        name: DNS\n        service_nam: typo\n",
            1,
        );
        assert_eq!(
            keys(&document),
            vec!["customers[0].services[0].service_nam".to_string()]
        );
    }

    #[test]
    fn reports_unknown_asset_key_by_position() {
        let document = CUSTOMER.replacen(
            "          - ip: 203.0.113.10\n",
            "          - ip: 203.0.113.10\n            range_end: 203.0.113.110\n",
            1,
        );
        assert_eq!(
            keys(&document),
            vec!["customers[0].services[0].assets[0].range_end".to_string()]
        );
    }

    #[test]
    fn reports_unknown_allowed_ports_key_by_position() {
        let document = CUSTOMER.replacen(
            "          tcp: [53]\n",
            "          tcp: [53]\n          tpc: [53]\n",
            1,
        );
        assert_eq!(
            keys(&document),
            vec!["customers[0].services[0].allowed_ports.tpc".to_string()]
        );
    }
}

#[cfg(test)]
mod prefix_tests {
    use super::*;

    fn customer(id: &str, prefixes: &[&str]) -> Customer {
        Customer {
            customer_id: id.into(),
            name: id.into(),
            prefixes: prefixes.iter().map(|p| (*p).into()).collect(),
            services: vec![],
        }
    }

    #[test]
    fn whole_prefix_needs_one_containing_owner_and_no_conflicting_prefix_or_asset() {
        let target: IpNet = "203.0.112.0/22".parse().unwrap();
        let owner = customer("owner", &["203.0.112.0/22", "2001:db8::/32"]);
        let inv = Inventory::new(vec![owner.clone()]);
        let context = inv.lookup_prefix(&target).unwrap().unwrap();
        assert_eq!(context.customer_id, "owner");
        assert!(context.service_id.is_none());
        assert!(context.interface.is_none());
        assert!(context.allowed_ports.udp.is_empty());
        assert!(
            inv.lookup_prefix(&"2001:db8:1::/48".parse().unwrap())
                .unwrap()
                .is_some()
        );
        for competing in [
            customer("other", &["203.0.115.0/24"]),
            customer("other", &["203.0.0.0/16"]),
        ] {
            assert!(
                Inventory::new(vec![owner.clone(), competing])
                    .lookup_prefix(&target)
                    .unwrap()
                    .is_none()
            );
        }
        let mut asset_owner = customer("other", &[]);
        asset_owner.services.push(Service {
            service_id: "svc".into(),
            name: "svc".into(),
            assets: vec![Asset {
                ip: "203.0.115.254".into(),
                role: None,
                interface: None,
            }],
            allowed_ports: AllowedPorts::default(),
        });
        assert!(
            Inventory::new(vec![owner, asset_owner])
                .lookup_prefix(&target)
                .unwrap()
                .is_none()
        );
        let partial = customer("owner", &["203.0.112.0/23", "203.0.114.0/23"]);
        assert!(
            Inventory::new(vec![partial])
                .lookup_prefix(&target)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn nul_in_inventory_stored_text_is_refused_without_echoing_it() {
        let marker = "seed-nul-inventory";
        let bad = format!("bad\0{marker}");
        let mut cases: Vec<(Inventory, &str)> = Vec::new();

        let mut customer_id = customer("c", &["203.0.113.0/24"]);
        customer_id.customer_id = bad.clone();
        cases.push((Inventory::new(vec![customer_id]), "customer_id"));

        let mut service_id = customer("c", &["203.0.113.0/24"]);
        service_id.services.push(Service {
            service_id: bad.clone(),
            name: "web".into(),
            assets: vec![],
            allowed_ports: AllowedPorts::default(),
        });
        cases.push((Inventory::new(vec![service_id]), "service_id"));

        let mut service_name = customer("c", &["203.0.113.0/24"]);
        service_name.services.push(Service {
            service_id: "web".into(),
            name: bad.clone(),
            assets: vec![],
            allowed_ports: AllowedPorts::default(),
        });
        cases.push((Inventory::new(vec![service_name]), "name"));

        let mut interface = customer("c", &["203.0.113.0/24"]);
        interface.services.push(Service {
            service_id: "web".into(),
            name: "web".into(),
            assets: vec![Asset {
                ip: "203.0.113.10".into(),
                role: None,
                interface: Some(bad.clone()),
            }],
            allowed_ports: AllowedPorts::default(),
        });
        cases.push((Inventory::new(vec![interface]), "interface"));

        for (inventory, field) in cases {
            let error = inventory.validate().unwrap_err().to_string();
            assert!(error.contains(field), "{field}: {error}");
            assert!(
                error.contains("must not contain a NUL character"),
                "{field}: {error}"
            );
            assert!(!error.contains(marker), "{field}: {error}");
        }
    }

    fn add_asset_service(customer: &mut Customer, service_id: &str, assets: &[&str]) {
        customer.services.push(Service {
            service_id: service_id.into(),
            name: service_id.into(),
            assets: assets
                .iter()
                .map(|ip| Asset {
                    ip: (*ip).into(),
                    role: None,
                    interface: None,
                })
                .collect(),
            allowed_ports: AllowedPorts::default(),
        });
    }

    #[test]
    fn longest_containing_network_wins_for_ipv4_in_both_file_orders() {
        let broad = customer("broad", &["203.0.113.0/24"]);
        let narrow = customer("narrow", &["203.0.113.128/25"]);
        for customers in [
            vec![broad.clone(), narrow.clone()],
            vec![narrow.clone(), broad.clone()],
        ] {
            let inv = Inventory::new(customers);
            let inside_narrow = inv.lookup_ip("203.0.113.200").unwrap();
            assert_eq!(inside_narrow.customer_id, "narrow");
            assert!(inside_narrow.service_id.is_none());
            assert_eq!(inv.lookup_ip("203.0.113.10").unwrap().customer_id, "broad");
        }
    }

    #[test]
    fn longest_containing_network_wins_for_ipv6_in_both_file_orders() {
        let broad = customer("broad", &["2001:db8::/32"]);
        let narrow = customer("narrow", &["2001:db8:8000::/48"]);
        for customers in [
            vec![broad.clone(), narrow.clone()],
            vec![narrow.clone(), broad.clone()],
        ] {
            let inv = Inventory::new(customers);
            let inside_narrow = inv.lookup_ip("2001:db8:8000::1").unwrap();
            assert_eq!(inside_narrow.customer_id, "narrow");
            assert!(inside_narrow.service_id.is_none());
            assert_eq!(inv.lookup_ip("2001:db8::1").unwrap().customer_id, "broad");
        }
    }

    #[test]
    fn longest_containing_network_keeps_a_listed_asset_for_ipv4() {
        let mut broad = customer("broad", &["203.0.113.0/24"]);
        add_asset_service(&mut broad, "plain", &[]);
        let mut narrow = customer("narrow", &["203.0.113.128/25"]);
        add_asset_service(&mut narrow, "dns", &["203.0.113.200"]);
        for customers in [
            vec![broad.clone(), narrow.clone()],
            vec![narrow.clone(), broad.clone()],
        ] {
            let inv = Inventory::new(customers);
            let listed = inv.lookup_ip("203.0.113.200").unwrap();
            assert_eq!(listed.customer_id, "narrow");
            assert_eq!(listed.service_id.as_deref(), Some("dns"));
            let unlisted = inv.lookup_ip("203.0.113.150").unwrap();
            assert_eq!(unlisted.customer_id, "narrow");
            assert!(unlisted.service_id.is_none());
        }
    }

    #[test]
    fn longest_containing_network_keeps_a_listed_asset_for_ipv6() {
        let mut broad = customer("broad", &["2001:db8::/32"]);
        add_asset_service(&mut broad, "plain", &[]);
        let mut narrow = customer("narrow", &["2001:db8:8000::/48"]);
        add_asset_service(&mut narrow, "dns", &["2001:db8:8000::1"]);
        for customers in [
            vec![broad.clone(), narrow.clone()],
            vec![narrow.clone(), broad.clone()],
        ] {
            let inv = Inventory::new(customers);
            let listed = inv.lookup_ip("2001:db8:8000::1").unwrap();
            assert_eq!(listed.customer_id, "narrow");
            assert_eq!(listed.service_id.as_deref(), Some("dns"));
            let unlisted = inv.lookup_ip("2001:db8:8000::2").unwrap();
            assert_eq!(unlisted.customer_id, "narrow");
            assert!(unlisted.service_id.is_none());
        }
    }

    #[test]
    fn two_customers_with_the_same_network_are_refused_in_either_order() {
        for (first, second) in [("a", "b"), ("b", "a")] {
            let document = format!(
                "customers:\n  - customer_id: {first}\n    name: {first}\n    prefixes: [203.0.113.0/24]\n  - customer_id: {second}\n    name: {second}\n    prefixes: [203.0.113.0/24]\n"
            );
            let error = Inventory::from_yaml(&document)
                .expect_err("two customers listing one network must be refused")
                .to_string();
            assert!(error.contains("203.0.113.0/24"), "{error}");
            assert!(error.contains(first) && error.contains(second), "{error}");
        }
    }

    #[test]
    fn two_customers_with_the_same_ipv6_network_spelling_are_refused() {
        let document = "\
customers:
  - customer_id: a
    name: A
    prefixes: [\"2001:db8::/32\"]
  - customer_id: b
    name: B
    prefixes: [\"2001:DB8:0:0:0:0:0:0/32\"]
";
        let error = Inventory::from_yaml(document)
            .expect_err("ipv6 spellings of one network must be refused")
            .to_string();
        assert!(error.contains("2001:db8::/32"), "{error}");
    }

    #[test]
    fn the_same_network_twice_in_one_customer_is_accepted() {
        let document = "\
customers:
  - customer_id: a
    name: A
    prefixes: [203.0.113.0/24, 203.0.113.0/24]
";
        let (inventory, _) = Inventory::from_yaml(document).unwrap();
        assert_eq!(
            inventory.lookup_ip("203.0.113.10").unwrap().customer_id,
            "a"
        );
    }

    #[test]
    fn overlapping_customers_are_ambiguous_for_prefix_lookup_in_both_orders() {
        let broad = customer("broad", &["203.0.113.0/24"]);
        let narrow = customer("narrow", &["203.0.113.128/25"]);
        for customers in [
            vec![broad.clone(), narrow.clone()],
            vec![narrow.clone(), broad.clone()],
        ] {
            let inv = Inventory::new(customers);
            for target in ["203.0.113.0/24", "203.0.113.128/25"] {
                assert!(
                    inv.lookup_prefix(&target.parse().unwrap())
                        .unwrap()
                        .is_none(),
                    "{target}"
                );
            }
        }
    }

    #[test]
    fn duplicate_network_spellings_with_host_bits_are_refused() {
        let document = "\
customers:
  - customer_id: a
    name: A
    prefixes: [\"203.0.113.5/24\"]
  - customer_id: b
    name: B
    prefixes: [\"203.0.113.0/24\"]
";
        let error = Inventory::from_yaml(document)
            .expect_err("truncated spellings of one network must be refused")
            .to_string();
        assert!(error.contains("203.0.113.0/24"), "{error}");
        assert!(error.contains('a') && error.contains('b'), "{error}");
    }

    #[test]
    fn two_customers_with_the_same_asset_are_refused_in_either_order() {
        for (first, second, first_ip, second_ip) in [
            ("a", "b", "203.0.113.10", "203.0.113.10"),
            ("b", "a", "203.0.113.10", "203.0.113.10"),
            ("a", "b", "2001:db8::10", "2001:DB8:0:0:0:0:0:10"),
        ] {
            let document = format!(
                "customers:\n  - customer_id: {first}\n    name: {first}\n    prefixes: []\n    services:\n      - service_id: s\n        name: S\n        assets: [{{ip: \"{first_ip}\"}}]\n  - customer_id: {second}\n    name: {second}\n    prefixes: []\n    services:\n      - service_id: s\n        name: S\n        assets: [{{ip: \"{second_ip}\"}}]\n"
            );
            let error = Inventory::from_yaml(&document)
                .expect_err("two customers listing one asset must be refused")
                .to_string();
            let canonical = first_ip.parse::<IpAddr>().unwrap().to_string();
            assert!(error.contains(&canonical), "{error}");
            assert!(error.contains(first) && error.contains(second), "{error}");
        }
    }

    #[test]
    fn the_same_asset_twice_in_one_customer_is_accepted() {
        let document = "\
customers:
  - customer_id: a
    name: A
    prefixes: []
    services:
      - service_id: first
        name: First
        assets: [{ip: 203.0.113.10}]
      - service_id: second
        name: Second
        assets: [{ip: 203.0.113.10}]
";
        let (inventory, _) = Inventory::from_yaml(document).unwrap();
        let context = inventory.lookup_ip("203.0.113.10").unwrap();
        assert_eq!(context.customer_id, "a");
        assert_eq!(context.service_id.as_deref(), Some("second"));
    }

    #[test]
    fn shared_ownership_cases_match_the_frontend_table() {
        #[derive(serde::Deserialize)]
        struct Case {
            name: String,
            customers: Vec<Customer>,
            query: String,
            kind: String,
            customer_id: Option<String>,
            service_id: Option<String>,
        }

        let cases: Vec<Case> =
            serde_json::from_str(include_str!("../../tests/fixtures/ownership_cases.json"))
                .unwrap();
        assert!(!cases.is_empty());
        for case in cases {
            let inventory = Inventory::new(case.customers);
            if case.query.contains('/') {
                let got = inventory
                    .lookup_prefix(&case.query.parse().unwrap())
                    .unwrap();
                match case.kind.as_str() {
                    "one" => {
                        let context =
                            got.unwrap_or_else(|| panic!("{}: expected one owner", case.name));
                        assert_eq!(Some(context.customer_id), case.customer_id, "{}", case.name);
                        assert_eq!(context.service_id, case.service_id, "{}", case.name);
                    }
                    "parts" | "none" => {
                        assert!(got.is_none(), "{}: expected no single owner", case.name)
                    }
                    other => panic!("{}: unknown kind {other}", case.name),
                }
            } else {
                let got = inventory.lookup_ip(&case.query);
                match case.kind.as_str() {
                    "one" => {
                        let context =
                            got.unwrap_or_else(|| panic!("{}: expected an owner", case.name));
                        assert_eq!(Some(context.customer_id), case.customer_id, "{}", case.name);
                        assert_eq!(context.service_id, case.service_id, "{}", case.name);
                    }
                    "none" => assert!(got.is_none(), "{}: expected no owner", case.name),
                    other => panic!("{}: unknown host kind {other}", case.name),
                }
            }
        }
    }

    #[test]
    fn invalid_prefix_or_asset_fails_load_and_lookup() {
        let owner = customer("owner", &["203.0.112.0/22"]);
        let mut hostname_asset = customer("other", &[]);
        hostname_asset.services.push(Service {
            service_id: "svc".into(),
            name: "svc".into(),
            assets: vec![Asset {
                ip: "web.example.net".into(),
                role: None,
                interface: None,
            }],
            allowed_ports: AllowedPorts::default(),
        });
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inventory.yaml");
        for (other, bad) in [
            (customer("other", &["198.51.100.0/33"]), "198.51.100.0/33"),
            (hostname_asset, "web.example.net"),
        ] {
            let inv = Inventory::new(vec![owner.clone(), other]);
            let error = inv
                .lookup_prefix(&"203.0.112.0/22".parse().unwrap())
                .unwrap_err();
            assert!(error.to_string().contains(bad), "{error}");
            std::fs::write(&path, serde_json::to_string(&inv).unwrap()).unwrap();
            let error = Inventory::load(&path).unwrap_err();
            assert!(error.to_string().contains(bad), "{error}");
        }
    }
}
