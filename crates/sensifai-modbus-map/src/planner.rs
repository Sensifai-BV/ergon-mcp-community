use std::collections::BTreeMap;

use crate::ModbusMapError;
use crate::schema::{ModbusDeviceMap, ModbusReadFunction};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedPointSlice {
    /// Index into the caller's requested `point_ids` list.
    pub request_index: usize,
    /// Index into `ModbusDeviceMap::points()`.
    pub map_point_index: usize,
    /// Offset from `PlannedPduRead::start_address`.
    pub offset_in_pdu: usize,
    /// Number of 16-bit registers (or 1 coil bit) to slice.
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedPduRead {
    pub function: ModbusReadFunction,
    pub start_address: u16,
    pub count: u16,
    pub slices: Vec<PlannedPointSlice>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadBatchPlan {
    pub pdus: Vec<PlannedPduRead>,
    pub requested_count: usize,
}

/// Plans minimal bounded read PDUs (`<= 125` registers or `<= 2000` coils) by sorting and
/// coalescing same-function reads separated by at most `max_gap`.
pub fn plan_read_spans(
    map: &ModbusDeviceMap,
    point_ids: &[&str],
    max_registers_per_pdu: u16,
    max_coils_per_pdu: u16,
    max_gap: u16,
) -> Result<ReadBatchPlan, ModbusMapError> {
    if max_registers_per_pdu == 0 || max_registers_per_pdu > 125 {
        return Err(ModbusMapError::PlanError(
            "max_registers_per_pdu must stay within 1..=125".into(),
        ));
    }
    if max_coils_per_pdu == 0 || max_coils_per_pdu > 2_000 {
        return Err(ModbusMapError::PlanError(
            "max_coils_per_pdu must stay within 1..=2000".into(),
        ));
    }

    #[derive(Clone, Copy)]
    struct Item {
        req_idx: usize,
        map_idx: usize,
        addr: u16,
        span: u16,
    }

    let mut by_fn: BTreeMap<ModbusReadFunction, Vec<Item>> = BTreeMap::new();
    for (req_idx, id) in point_ids.iter().enumerate() {
        let Some(map_idx) = map.index_of(id) else {
            return Err(ModbusMapError::UnknownPoint((*id).to_string()));
        };
        let p = &map.points()[map_idx];
        let span = p.slot_count();
        let cap = if p.function.is_bit_area() {
            max_coils_per_pdu
        } else {
            max_registers_per_pdu
        };
        if span > cap {
            return Err(ModbusMapError::PlanError(format!(
                "point `{}` span {} exceeds configured PDU limit {}",
                p.tag_id.as_str(),
                span,
                cap
            )));
        }
        by_fn.entry(p.function).or_default().push(Item {
            req_idx,
            map_idx,
            addr: p.address,
            span,
        });
    }

    let mut pdus = Vec::new();
    for (function, mut items) in by_fn {
        let cap = if function.is_bit_area() {
            u32::from(max_coils_per_pdu)
        } else {
            u32::from(max_registers_per_pdu)
        };
        items.sort_by_key(|it| (it.addr, it.span));

        let mut cur_start: Option<u32> = None;
        let mut cur_end: u32 = 0;
        let mut cur_items: Vec<Item> = Vec::new();

        for it in items {
            let s = u32::from(it.addr);
            let e = s + u32::from(it.span);
            match cur_start {
                None => {
                    cur_start = Some(s);
                    cur_end = e;
                    cur_items.push(it);
                }
                Some(cs) => {
                    let new_end = cur_end.max(e);
                    let gap_ok = s <= cur_end + u32::from(max_gap);
                    let len_ok = (new_end - cs) <= cap;
                    if gap_ok && len_ok {
                        cur_end = new_end;
                        cur_items.push(it);
                    } else {
                        pdus.push(build_pdu(
                            function,
                            cs as u16,
                            (cur_end - cs) as u16,
                            &cur_items,
                        ));
                        cur_items.clear();
                        cur_start = Some(s);
                        cur_end = e;
                        cur_items.push(it);
                    }
                }
            }
        }
        if let Some(cs) = cur_start {
            pdus.push(build_pdu(
                function,
                cs as u16,
                (cur_end - cs) as u16,
                &cur_items,
            ));
        }

        fn build_pdu(
            function: ModbusReadFunction,
            start_address: u16,
            count: u16,
            items: &[Item],
        ) -> PlannedPduRead {
            let slices = items
                .iter()
                .map(|it| PlannedPointSlice {
                    request_index: it.req_idx,
                    map_point_index: it.map_idx,
                    offset_in_pdu: usize::from(it.addr - start_address),
                    count: usize::from(it.span),
                })
                .collect();
            PlannedPduRead {
                function,
                start_address,
                count,
                slices,
            }
        }
    }

    Ok(ReadBatchPlan {
        pdus,
        requested_count: point_ids.len(),
    })
}
