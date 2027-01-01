tests = [
  'address_cache.py',
  'basic.py',
  'bind_port.py',
  'cmd_dump.py',
  'cmd_fsck.py',
  'cmd_import.py',
  'cmd_join.py',
  'cmd_keys.py',
  'key_unreadable.py',
  'cmd_misc.py',
  'conf_d.py',
  'reload_handshake.py',
  'refused_start.py',
  'cmd_net.py',
  'cmd_purge_outgoing.py',
  'tcponly_hub_restart.py',
  'autoconnect_connectto.py',
  'connectto_incoming.py',
  'crossing_dials.py',
  'redial_remembered.py',
  'redial_worked.py',
  'remembered_port.py',
  'cmd_sign_verify.py',
  'commandline.py',
  'dead_neighbour.py',
  'device.py',
  'device_multicast.py',
  'executables.py',
  'import_export.py',
  'invite.py',
  'invite_tinc_up.py',
  'join_slow.py',
  'loss_count.py',
  'loss_family.py',
  'net.py',
  'proxy.py',
  'sandbox.py',
  'scripts.py',
  'security.py',
  'splice.py',
  'sptps_basic.py',
  'sptps_cipher_suites.py',
  'path_order_parse.py',
  'variables.py',
]

if opt_crypto != 'nolegacy'
  tests += [
    'algorithms.py',
    'legacy_protocol.py',
  ]
endif

if os_name == 'linux'
  tests += [
    'bind_address.py',
    'device_raw_socket.py',
    'device_tap.py',
    'names.py',
    'names_crossing.py',
    'names_silent.py',
    'script_env.py',
    'net_compression.py',
    'ns_ping.py',
    'tcp_holepunch.py',
    'direct_path.py',
    'punch_candidates.py',
  ]
  if not opt_systemd.disabled()
    tests += 'systemd.py'
  endif
endif

if cdata.has('HAVE_FD_DEVICE')
  tests += 'device_fd.py'
endif

if os_name == 'linux' and cdata.has('HAVE_FD_DEVICE')
  tests += [
    'udp_pin.py',
    'udp_pin_family.py',
    'udp_pin_peers.py',
    'udp_pin_reload.py',
    'udp_pin_spread.py',
    'burst_loss.py',
    'data_over_tcp.py',
    'pass_on.py',
    'udp_knobs_udp.py',
    'udp_knobs_tcp.py',
    'udp_knobs_reflexive.py',
    'udp_keepalive.py',
    'moved_peer.py',
    'neighbour_link.py',
    'path_order_answer_port.py',
    'path_order_default.py',
    'path_order_fallback.py',
    'path_order_first_step.py',
    'path_order_local.py',
    'path_order_move.py',
    'path_order_names.py',
    'path_order_noflap.py',
    'path_order_order.py',
    'path_order_set.py',
    'path_order_tcp.py',
    'rekey_loss.py',
    'relay_choice.py',
    'relay_choice_tcp.py',
    'relay_sender.py',
    'req_key_crossed.py',
    'req_key_way.py',
    'rtt.py',
    'shared_address.py',
    'silent_hub.py',
    'silent_udp.py',
    'tcponly_relay.py',
  ]
endif

exe_splice = executable(
  'splice',
  sources: 'splice.c',
  dependencies: deps_common,
  implicit_include_directories: false,
  include_directories: inc_conf,
  build_by_default: false,
)

env_vars = {
  'TINC_PATH': exe_tinc.full_path(),
  'TINCD_PATH': exe_tincd.full_path(),
  'PYTHON_PATH': python_path,
  'SPLICE_PATH': exe_splice.full_path(),
  'SPTPS_TEST_PATH': exe_sptps_test.full_path(),
  'SPTPS_KEYPAIR_PATH': exe_sptps_keypair.full_path(),
}

deps_test = [
  exe_tinc,
  exe_tincd,
  exe_splice,
  exe_sptps_test,
  exe_sptps_keypair,
]

test_wd = meson.current_build_dir()
test_src = meson.current_source_dir()

# PathOrder stage 2 waits for its real timers (a 60 s re-check, up to 120 s for a return)
long_tests = [
  'autoconnect_connectto.py',
  'burst_loss.py',
  'crossing_dials.py',
  'dead_neighbour.py',
  'direct_path.py',
  'join_slow.py',
  'loss_count.py',
  'loss_family.py',
  'names.py',
  'names_silent.py',
  'moved_peer.py',
  'neighbour_link.py',
  'pass_on.py',
  'path_order_default.py',
  'path_order_fallback.py',
  'path_order_local.py',
  'path_order_move.py',
  'path_order_noflap.py',
  'path_order_order.py',
  'redial_remembered.py',
  'relay_choice.py',
  'relay_choice_tcp.py',
  'redial_worked.py',
  'relay_sender.py',
  'rekey_loss.py',
  'remembered_port.py',
  'req_key_crossed.py',
  'req_key_way.py',
  'shared_address.py',
  'silent_hub.py',
  'silent_udp.py',
  'tcponly_hub_restart.py',
  'tcponly_relay.py',
  'udp_keepalive.py',
  'udp_pin_family.py',
]

foreach test_name : tests
  if meson_version.version_compare('>=0.52')
    env = environment(env_vars)
  else
    env = environment()
    foreach k, v : env_vars
      env.set(k, v)
    endforeach
  endif
  env.set('TEST_NAME', test_name)

  test(test_name,
       python,
       args: test_src / test_name,
       suite: 'integration',
       timeout: test_name in long_tests ? 300 : 60,
       env: env,
       depends: deps_test,
       workdir: test_wd)
endforeach

