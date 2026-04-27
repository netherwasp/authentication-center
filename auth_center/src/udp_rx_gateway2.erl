-module(udp_rx_gateway2).
-behaviour(gen_statem).

-export([stop/0, start_link/0]).
-export([init/1, callback_mode/0, handle_event/4, terminate/3, code_change/4]).
-record(record, {socket, port}).

stop() ->
    gen_statem:stop(?MODULE).

start_link() ->
    gen_statem:start_link({global, ?MODULE}, ?MODULE, [], []).

init([Ip_address]) ->
    {ok, wait, #record{}, {next_event, cast, {ip_update, Ip_address}}}.

%% state_functions | handle_event_function | [_, state_enter].
callback_mode() ->
    handle_event_function.

handle_event(cast, {ip_update, Ip_address}, wait, Rx2) ->
    io:format("RX2_GW started~n"),
    {ok, RX2_GW_Socket} = gen_udp:open(0, [{ip, Ip_address}, binary]),
    {ok, RX2_port} = inet:port(RX2_GW_Socket),
    gen_statem:cast({global, app_auth_center_handler}, {rx2_port_save, RX2_port}),
    gen_statem:cast({global, user_auth_center_handler}, {rx2_port_save, RX2_port}),
    self() ! rx_receive, 
    {next_state, socket_open, Rx2#record{socket = RX2_GW_Socket, port = RX2_port}};

handle_event(info, rx_receive, socket_open, Rx2) ->
    receive
        {udp, Socket, Host, _RX_port, Packet} ->
            io:format("RX2 received~n"),
            io:format("Socket: ~lp~n", [Socket]),
            io:format("Host: ~lp~n", [Host]),
            % io:format("Packet: ~lp~n", [Packet]),
            % gen_statem:cast({global, app_auth_center_handler}, {sender_ip_save, Host}),
            <<AAD:220/bytes, Tag:16/bytes, AES_Encrypted_message/bitstring>> = Packet,
            <<_Temp_ids:96/bytes, Message_rand:96/bytes, _Sequence_number:2/bytes, Message_type:8/bytes, _Message_size:8/bytes, _Reserved:10/bytes>> = AAD,
            <<Message_rand1:128, Message_rand2:128, Message_rand3:128, Message_rand4:128, Message_rand5:128, Message_rand6:128>> = Message_rand,
            Message_rand_parsed = [Message_rand1, Message_rand2, Message_rand3, Message_rand4, Message_rand5, Message_rand6],
            case Message_type of
                <<"FFFFFFFF">> ->
                    gen_statem:cast({global, user_auth_center_handler}, {Host, AAD, Tag, AES_Encrypted_message, Message_rand_parsed})
            end,
            self() ! rx_receive, 
            {keep_state, Rx2}
            
    after
        60000 ->
        %     io:format("re-establishing...~n"),
            gen_udp:close(Rx2#record.socket),
            gen_statem:cast({global, app_auth_center_handler}, ip_request),
            {next_state, wait, Rx2}
    end;

handle_event(_EventType, _EventContent, _State, _Data) ->
    keep_state_and_data.

terminate(_Reason, _State, _Data) ->
    ok.

code_change(_OldVsn, State, Data, _Extra) ->
    {ok, State, Data}.
