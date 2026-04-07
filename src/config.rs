use std::fs;

use clap::{App, Arg};
use serde::Deserialize;

/// Parameters used by the driver program to generate test data.
#[derive(Deserialize, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Simulate weighted heavy hitters. In this mode, the aggregators compute the subset of inputs
    /// whose total weight exceed a given threshold. Each stage can use its own threshold.
    WeightedHeavyHitters {
        /// The weighted heavy hitters thresholds, one per stage.
        thresholds: Vec<f64>,
    },

    /// Simulate attribute-based metrics. In this mode, the aggregators agree on a set of
    /// attributes to use to partition the metrics.
    AttributeBasedMetrics {
        /// For testing purposes, the driver will sample `num_attributes` inputs from the same
        /// distribution as the clients.
        num_attributes: usize,
    },

    /// Simulate plain metrics, aggregated using Prio3 instead of Mastic.
    PlainMetrics,
}

#[derive(Deserialize)]
pub struct Config {
    /// Number of bits in each stage / dimension.
    pub data_bits: Vec<usize>,

    /// Number of histogram buckets for the FLP range check.
    pub hist_buckets: usize,

    /// Hamming radii used when aggregating neighboring prefixes on the server.
    pub hamming_radius: Vec<usize>,

    /// The servers will output the collection of strings that more than a `threshold` of clients
    /// hold.
    pub add_report_share_batch_size: usize,

    /// Similar to `add_report_share_batch_size` but with a greater threshold.
    pub query_flp_batch_size: usize,

    /// Zipf parameter: Number of distinct strings.
    pub zipf_unique_buckets: usize,

    /// Mode of operation in which to test Mastic.
    pub mode: Mode,

    /// Zipf parameter: The distribution from which each client chooses its input.
    pub zipf_exponent: f64,

    /// The `IP:port` tuple for server 0.
    pub server_0: String,

    /// The `IP:port` tuple for server 1.
    pub server_1: String,
}

impl Config {
    pub fn total_data_bits(&self) -> usize {
        self.data_bits.iter().sum()
    }

    pub fn stage_index_for_depth(&self, depth: usize) -> usize {
        assert!(!self.data_bits.is_empty());
        let mut prefix = 0usize;
        for (stage_idx, stage_bits) in self.data_bits.iter().enumerate() {
            prefix += stage_bits;
            if depth <= prefix {
                return stage_idx;
            }
        }
        self.data_bits.len() - 1
    }

    pub fn stage_start(&self, stage_idx: usize) -> usize {
        self.data_bits[..stage_idx].iter().sum()
    }
}

pub fn get_config(filename: &str) -> Config {
    let toml_data = &fs::read_to_string(filename).expect("Cannot open TOML file");
    toml::from_str(toml_data).expect("Cannot parse TOML config")
}

pub fn get_args(
    name: &str,
    get_server_id: bool,
    get_n_reqs: bool,
    get_malicious: bool,
) -> (Config, i8, usize, f32) {
    let mut flags = App::new(name)
        .version("0.1")
        .about("Mastic: Private Aggregated Statistics through Fully Linear Proofs")
        .arg(
            Arg::with_name("config")
                .short("c")
                .long("config")
                .value_name("FILENAME")
                .help("Location of JSON config file")
                .required(true)
                .takes_value(true),
        )
        .arg(
            Arg::with_name("server0")
                .short("s0")
                .long("server-0")
                .value_name("STRING")
                .help("Aggregator 0 host path to connect to, e.g., 0.0.0.0:8000")
                .required(false)
                .takes_value(true),
        )
        .arg(
            Arg::with_name("server1")
                .short("s0")
                .long("server-1")
                .value_name("STRING")
                .help("Aggregator 1 host path to connect to, e.g., 0.0.0.0:8001")
                .required(false)
                .takes_value(true),
        );
    if get_server_id {
        flags = flags.arg(
            Arg::with_name("server_id")
                .short("i")
                .long("server_id")
                .value_name("NUMBER")
                .help("Zero-indexed ID of server")
                .required(true)
                .takes_value(true),
        );
    }
    if get_n_reqs {
        flags = flags.arg(
            Arg::with_name("num_clients")
                .short("n")
                .long("num_clients")
                .value_name("NUMBER")
                .help("Number of client requests to generate")
                .required(true)
                .takes_value(true),
        );
    }
    if get_malicious {
        flags = flags.arg(
            Arg::with_name("malicious")
                .short("m")
                .long("malicious")
                .value_name("NUMBER")
                .help("Percentage of malicious clients")
                .required(false)
                .takes_value(true),
        );
    }

    let flags = flags.get_matches();
    let mut config = get_config(flags.value_of("config").unwrap());

    let mut server_id = -1;
    if get_server_id {
        server_id = flags.value_of("server_id").unwrap().parse().unwrap();
    } else {
        // If it's the leader.
        if flags.is_present("server0") {
            config.server_0 = flags.value_of("server0").unwrap().parse().unwrap();
        }
        if flags.is_present("server1") {
            config.server_1 = flags.value_of("server1").unwrap().parse().unwrap();
        }
    }

    let mut n_reqs = 0;
    if get_n_reqs {
        n_reqs = flags.value_of("num_clients").unwrap().parse().unwrap();
    }

    let mut malicious = 0.0;
    if flags.is_present("malicious") {
        malicious = flags.value_of("malicious").unwrap().parse::<f32>().unwrap();
    }

    (config, server_id, n_reqs, malicious)
}
